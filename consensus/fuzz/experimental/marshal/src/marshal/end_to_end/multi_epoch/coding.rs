//! Multi-epoch end-to-end runs of the coding marshal
//! (`exp_marshal_e2e_coding_cert_mock_multi_epoch`).
//!
//! The input, the epochs and their schemes, the network, the epoch
//! orchestrator, the pruning of completed epochs, the crash and the liveness
//! contract are those of the standard deferred runs (see the parent module).
//! The honest stack differs:
//! - each incarnation of an honest node runs a shard engine on the block
//!   channel, which verifies shards under the scheme of their epoch, and a
//!   [`Marshaled`] wrapper over every epoch's scheme and the run's epocher;
//! - the floor of an engine is a coding commitment: genesis's in epoch 0,
//!   above it the commitment of the block at the last height of the epoch
//!   before, read from marshal, or the boundary commitment the node read from
//!   marshal while it held the boundary delivery unacknowledged.
//!
//! Each Byzantine node runs one coding disrupter per epoch on that epoch's
//! subchannels, stale on its own draws as in the standard runs. Its disrupter
//! of epoch 0 also holds the shard channel: it replays mutated honest shards
//! and, on the views it leads in epoch 0, proposes faulty coded blocks, forged
//! heights in a forged run.
//!
//! The checks are those of the standard runs but RD-2, plus the coding shard
//! checks: RD-1 and RB-1 over every honest shard engine at the crash and at the
//! end, and RB-2 over the blocks each incarnation's shard engine held.

use super::{
    super::{
        app::NodeRole,
        block_disrupter::HeightOffset,
        coding_disrupter::{self, CodingFaults, LeaderLog, ShardBurst},
        coding_stack::{
            CodingB, CodingCoded, CodingCtx, CodingSchemeOf, CodingVariant, CommitmentOf,
            ShardsMailbox, coding_genesis, reset_encode_ledger, sample_shards_mailbox_size,
        },
        runner::{
            HeldBlocks, check_eviction, check_shard_engines, end_shard_check, led_by,
            spawn_held_blocks,
        },
    },
    *,
};
use commonware_consensus::{
    CertifiableBlock as _,
    simplex::marshal::{
        coding::{Marshaled, MarshaledConfig, shards},
        mocks::application::Application,
    },
};
use commonware_consensus_fuzz_core::{
    journaled_votes_with_digest, try_journaled_votes_with_digest,
};
use commonware_cryptography::{Committable as _, Sha256};
use commonware_runtime::Metrics as _;
use rand_core::Rng as _;

/// The honest node's application.
type CodingApp<P> = SelectedBlockBuilderApp<CodingCtx<P>, SchemeOf<P>, CodingB<P>>;
/// A node's coding wrapper over every epoch's scheme and the run's epocher.
type NodeMarshaled<P> = Marshaled<
    deterministic::Context,
    CodingApp<P>,
    CodingB<P>,
    CodingSchemeOf,
    Sha256,
    MultiEpochProvider<SchemeOf<P>>,
    Sequential,
    FixedEpocher,
>;
/// A node's coding marshal mailbox.
type CodingMailbox<P> = Mailbox<SchemeOf<P>, CodingVariant<P>>;
/// The commitment the engines of each epoch start from.
type Anchors<P> = Arc<Mutex<BTreeMap<Epoch, CommitmentOf<P>>>>;
/// The epoch and journal partition of a node's running engine, with what that
/// engine reported of its own votes and of certificates.
type CodingEngineRecord<P> = Arc<
    Mutex<
        Option<(
            Epoch,
            String,
            Arc<Mutex<ReportedArtifacts<CommitmentOf<P>>>>,
        )>,
    >,
>;

/// The entry of `exp_marshal_e2e_coding_cert_mock_multi_epoch`: the
/// multi-epoch run of `envelope`'s input under its stacked faults, as
/// `fuzz_marshal_standard_multi_epoch` runs it, on the coding marshal: a shard
/// engine for each honest node incarnation, engines that start from coding
/// commitments, and a coding disrupter for each epoch.
///
/// The disrupter input forges heights as every coding run's does
/// (`forged`). RD-1 is checked as in every coding run, with the precondition
/// of `fuzz_marshal_coding_compound`; a [`Muxer`] forwards each message it
/// reads to its subchannel without waiting.
pub fn fuzz_marshal_coding_multi_epoch<P>(
    mut envelope: FaultEnvelope<MarshalMultiEpochInput>,
) -> Report
where
    P: MultiEpochSimplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let _committee = committee::arm::<P>(&mut envelope.inner.base);
    let _knobs = knobs::arm(&envelope.inner.base, Stack::Coding);
    run_envelope(forged(envelope), run_coding_multi_epoch::<P>)
}

/// What survives an honest node's crash: its sink, the boundary commitments it
/// recorded, the epochs it entered, the record of its running engine, its
/// latest marshal mailbox and what its finalized stores did.
struct CodingNode<P: Simplex> {
    application: Application<CodingB<P>>,
    anchors: Anchors<P>,
    entered: Arc<Mutex<BTreeSet<Epoch>>>,
    engine: CodingEngineRecord<P>,
    mailbox: Arc<Mutex<Option<CodingMailbox<P>>>>,
    stores: Stores,
}

impl<P: Simplex> Clone for CodingNode<P> {
    fn clone(&self) -> Self {
        Self {
            application: self.application.clone(),
            anchors: self.anchors.clone(),
            entered: self.entered.clone(),
            engine: self.engine.clone(),
            mailbox: self.mailbox.clone(),
            stores: self.stores.clone(),
        }
    }
}

impl<P: Simplex> CodingNode<P> {
    fn new() -> Self {
        Self {
            application: Application::manual_ack(),
            anchors: Arc::default(),
            entered: Arc::default(),
            engine: Arc::default(),
            mailbox: Arc::default(),
            stores: Stores::default(),
        }
    }

    fn highest_epoch(&self) -> Epoch {
        self.entered.lock().last().copied().unwrap_or(Epoch::zero())
    }
}

/// What every honest node of a coding run shares.
struct CodingCluster<P: Simplex> {
    participants: Vec<PublicKeyOf<P>>,
    /// The schemes of every epoch, by epoch and then participant.
    schemes: Vec<Vec<SchemeOf<P>>>,
    epocher: FixedEpocher,
    genesis: CodingCoded<P>,
    block_contexts: BlockContextRegistry<CodingCtx<P>>,
    log: FinalizedLog,
    finalized: HonestFinalizations,
    stack: Arc<str>,
    input: MarshalMultiEpochInput,
    faulty_config: FaultyConfig,
    /// The mailbox size of every shard engine.
    shards_mailbox_size: NonZeroUsize,
    /// The highest epoch an honest node entered.
    cluster_epoch: Arc<AtomicU64>,
    /// The acknowledgement window of every honest marshal.
    max_pending_acks: NonZeroUsize,
    /// The certification verdicts of every honest node.
    certification_agreement: CertificationAgreementInvariant<CommitmentOf<P>>,
    /// The header checks of each honest node, by participant index, shared by
    /// its incarnations.
    header_mismatch: Vec<HeaderMismatchInvariant<P, FaultyConfig, CommitmentOf<P>>>,
    /// The run's input, as the automaton checks print it.
    probe_input: Arc<str>,
    nodes: Vec<CodingNode<P>>,
}

impl<P> CodingCluster<P>
where
    P: MultiEpochSimplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    /// Starts honest node `idx` with every task under `parent`; `ack_delay` makes
    /// its application slow to acknowledge. Returns the height its marshal
    /// dispatches first with the processed height its actor records, its
    /// shard engine's mailbox and its tasks.
    async fn start_honest(
        &self,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        parent: &deterministic::Context,
        idx: usize,
        ack_delay: Duration,
    ) -> ((Height, ProcessedTap), ShardsMailbox<P>, LiveTasks) {
        let validator = self.participants[idx].clone();
        let node = self.nodes[idx].clone();
        let context = parent
            .child("validator")
            .with_attribute("public_key", &validator);
        let (vote, certificate, simplex_resolver) = channel_cut::wrap_engine(
            &validator,
            register_engine_networks::<P>(parent, oracle, validator.clone()).await,
        );
        let provider = MultiEpochProvider::new(
            self.schemes
                .iter()
                .map(|by_participant| by_participant[idx].clone()),
        );

        spawn_acknowledger(&context, &node.application, ack_delay);
        let page_cache = CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE));
        let prefix = storage_io::marshal_prefix(&validator);
        let config = Config {
            provider: provider.clone(),
            epocher: self.epocher.clone(),
            start: Start::Genesis(Arc::new(self.genesis.clone())),
            mailbox_size: sizes::mailbox(NZUsize!(100)),
            view_retention: ViewDelta::new(10),
            max_repair: sizes::max_repair(NZUsize!(10)),
            max_pending_acks: self.max_pending_acks,
            block_codec_config: (),
            partition_prefix: prefix.clone(),
            prunable_items_per_section: sizes::items_per_section(NZU64!(10)),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: page_cache.clone(),
            strategy: Sequential,
        };
        let control = oracle.control(validator.clone());
        let (backfill_sender, backfill_receiver) = control.register(1, TEST_QUOTA).await.unwrap();
        let backfill_receiver = channel_cut::wrap(
            &validator,
            CutChannel::MarshalBackfill,
            clog::wrap(&context, &validator, backfill_receiver),
        );
        let production = knobs::armed().production;
        let backfill = resolver::init(
            context.child("resolver"),
            knobs::resolver_config(resolver::Config {
                name: validator.clone(),
                peer_provider: oracle.manager(),
                blocker: oracle.control(validator.clone()),
                mailbox_size: config.mailbox_size,
                fetch_timeout: NonZeroDuration::new_panic(production.fetch_timeout()),
                fetch_retry_delay: production.fetch_retry_delay(),
                priority_requests: production.priority_requests(),
                priority_responses: production.priority_responses(),
            }),
            (backfill_sender, backfill_receiver),
        );
        // Coding disseminates shards on the block channel instead of whole
        // blocks; the engine verifies them under the scheme of their epoch.
        let (shard_engine, shard_mailbox) = shards::Engine::new(
            context.child("shards"),
            knobs::shards_config(shards::Config {
                verifier_provider: provider.clone(),
                blocker: oracle.control(validator.clone()),
                block_codec_config: (),
                strategy: Sequential,
                mailbox_size: self.shards_mailbox_size,
                peer_buffer_size: production.peer_buffer_size(),
                records: knobs::shard_records(),
                peer_provider: oracle.manager(),
            }),
        );
        let (shard_sender, shard_receiver) = control.register(2, TEST_QUOTA).await.unwrap();
        let shard_task = shard_engine.start((
            shard_sender,
            ingress::counted(
                &validator,
                channel_cut::wrap(
                    &validator,
                    CutChannel::BlockRelay,
                    clog::wrap(&context, &validator, shard_receiver),
                ),
            ),
        ));

        let storage = |label| wrap_context(context.child(label), &prefix);
        let finalizations = prunable::Archive::init(
            storage("finalizations_by_height"),
            archive_config(
                &prefix,
                "finalizations-by-height",
                page_cache.clone(),
                SchemeOf::<P>::certificate_codec_config_unbounded(),
            ),
        )
        .await
        .expect("failed to initialize the finalizations archive");
        let blocks = prunable::Archive::init(
            storage("finalized_blocks"),
            archive_config(&prefix, "finalized-blocks", page_cache, ()),
        )
        .await
        .expect("failed to initialize the finalized blocks archive");
        let (blocks, finalizations) = node.stores.wrap(
            self.log.blocks(blocks),
            self.log.certificates(finalizations, provider.clone()),
            idx,
            &self.stack,
        );
        let processed = ProcessedTap::default();
        let (actor, mailbox, floor) = Actor::<_, CodingVariant<P>, _, _, _, _, _, Exact>::init(
            wrap_context(
                TappedContext::new(context.child("actor"), processed.clone()),
                &prefix,
            ),
            finalizations,
            blocks,
            config,
        )
        .await;
        let dispatch_from = floor
            .processed()
            .map_or(Height::zero(), |processed| processed.height().next());

        let config = hetero::armed().node(
            idx,
            self.input.base.term_length,
            hetero::base(&self.input.base),
        );
        let application = CodingApp::<P>::new(
            NodeRole::Honest,
            self.input.base.application,
            self.faulty_config,
            None,
            config.handoff,
        )
        .with_block_contexts(self.block_contexts.clone())
        .with_phase_delay(hetero::verify_delay(
            idx,
            config.knobs.certification_timeout(),
        ));
        let (sender, boundaries) = mpsc::unbounded_channel();
        #[cfg(test)]
        let boundaries = seams::late_boundaries(&context, idx, boundaries);
        let boundary = Boundary {
            epocher: self.epocher.clone(),
            sender,
            _block: PhantomData,
        };
        let delivery = DeliveryReporter::new(
            idx,
            node.application.clone(),
            Some(self.max_pending_acks),
            self.stack.clone(),
        );
        let actor_task = actor.start(
            Reporters::<DeliveryReporter<CodingB<P>>, Boundary<CodingB<P>>>::from((
                Some(delivery),
                Some(boundary),
            )),
            shard_mailbox.clone(),
            backfill,
        );
        let marshaled = Marshaled::new(
            context.child("marshaled"),
            MarshaledConfig {
                application,
                marshal: mailbox.clone(),
                shards: shard_mailbox.clone(),
                verifier_provider: provider,
                strategy: Sequential,
                epocher: self.epocher.clone(),
            },
        );
        let observed = ObservedMarshal {
            validator: idx,
            probe_input: self.probe_input.clone(),
            context: Arc::new(Mutex::new(context.child("automaton_invariants"))),
            inner: marshaled.clone(),
            certification_agreement: self.certification_agreement.clone(),
            header_mismatch: self.header_mismatch[idx].clone(),
            verified: None,
            refused_blocks: None,
        };
        *node.mailbox.lock() = Some(mailbox.clone());

        let (mux, votes, vote_backup) = Muxer::builder(context.child("vote_mux"), vote.0, vote.1)
            .with_backup()
            .build();
        mux.start();
        let (mux, certificates, certificate_backup) = Muxer::builder(
            context.child("certificate_mux"),
            certificate.0,
            certificate.1,
        )
        .with_backup()
        .build();
        mux.start();
        let (mux, resolvers) = Muxer::new(
            context.child("resolver_mux"),
            simplex_resolver.0,
            simplex_resolver.1,
        );
        mux.start();

        let orchestrator = CodingOrchestrator::<P> {
            idx,
            node,
            schemes: self
                .schemes
                .iter()
                .map(|by_participant| by_participant[idx].clone())
                .collect(),
            participants: self.participants.clone(),
            oracle: oracle.clone(),
            epocher: self.epocher.clone(),
            genesis: self.genesis.commitment(),
            mailbox,
            marshaled,
            observed,
            finalized: self.finalized.clone(),
            votes,
            certificates,
            resolvers,
            vote_backup,
            certificate_backup,
            boundaries,
            prune: self.input.prune_completed_epochs,
            stack: self.stack.clone(),
            term_length: self.input.base.term_length,
            optimistic_views: config.optimistic_views,
            forwarding: config.forwarding,
            knobs: config.knobs,
            cluster_epoch: self.cluster_epoch.clone(),
            storage_victim: victim(&prefix).is_some(),
        };
        let orchestrator_task = context
            .child("orchestrator")
            .spawn(move |context| orchestrator.run(context));
        (
            (dispatch_from, processed),
            shard_mailbox,
            LiveTasks::new(
                [
                    ("actor", actor_task),
                    ("shards", shard_task),
                    ("orchestrator", orchestrator_task),
                ],
                [],
            ),
        )
    }
}

/// The epoch orchestrator of one incarnation of an honest coding node.
struct CodingOrchestrator<P: Simplex>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    idx: usize,
    node: CodingNode<P>,
    schemes: Vec<SchemeOf<P>>,
    participants: Vec<PublicKeyOf<P>>,
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    epocher: FixedEpocher,
    genesis: CommitmentOf<P>,
    mailbox: CodingMailbox<P>,
    marshaled: NodeMarshaled<P>,
    /// The automaton the engines run: `marshaled` behind the automaton checks.
    observed: ObservedMarshal<P, NodeMarshaled<P>, CommitmentOf<P>>,
    finalized: HonestFinalizations,
    votes: MuxHandle<NetworkSender<P>>,
    certificates: MuxHandle<NetworkSender<P>>,
    resolvers: MuxHandle<NetworkSender<P>>,
    vote_backup: Backup<P>,
    certificate_backup: Backup<P>,
    boundaries: mpsc::UnboundedReceiver<(Epoch, Sha256Digest, Exact)>,
    prune: bool,
    stack: Arc<str>,
    term_length: commonware_consensus::types::TermLength,
    optimistic_views: ViewDelta,
    forwarding: commonware_consensus::simplex::ForwardPolicy,
    /// The engine timers, view retention, skip policy and vote tracking.
    knobs: KnobPlan,
    cluster_epoch: Arc<AtomicU64>,
    /// Whether the node's marshal storage is the victim of a storage plan, whose
    /// failures stop the marshal actor and close the reporter.
    storage_victim: bool,
}

impl<P> CodingOrchestrator<P>
where
    P: MultiEpochSimplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    /// The last height of `epoch`.
    fn last(&self, epoch: Epoch) -> Height {
        self.epocher
            .last(epoch)
            .expect("the epocher covers every epoch")
    }

    /// The commitment of the block marshal serves at `height`.
    async fn commitment_at(&self, height: Height) -> Option<CommitmentOf<P>> {
        self.mailbox
            .get_block(height)
            .await
            .map(|block| block.commitment())
    }

    /// The floor of `epoch`'s engine: genesis for epoch 0; otherwise the
    /// commitment of the block at the last height of the epoch before, as
    /// marshal serves it, or the boundary commitment the node recorded when it
    /// crossed.
    async fn floor(&self, epoch: Epoch) -> CommitmentOf<P> {
        let Some(previous) = epoch.previous() else {
            return self.genesis;
        };
        #[cfg(test)]
        let from_marshal = !seams::anchors_only();
        #[cfg(not(test))]
        let from_marshal = true;
        if from_marshal && let Some(commitment) = self.commitment_at(self.last(previous)).await {
            return commitment;
        }
        reach::record(ANCHOR_FALLBACK);
        #[cfg(test)]
        if seams::anchors_lost() {
            self.node.anchors.lock().clear();
        }
        *self
            .node
            .anchors
            .lock()
            .get(&epoch)
            .expect("a node records the boundary commitment before it acknowledges the boundary")
    }

    /// Starts the engine of `epoch` on that epoch's subchannels.
    async fn start_engine(&mut self, context: &deterministic::Context, epoch: Epoch) -> Handle<()> {
        let floor = self.floor(epoch).await;
        let scheme =
            self.schemes[usize::try_from(epoch.get()).expect("epoch fits in usize")].clone();
        let participants: Set<PublicKeyOf<P>> = self
            .participants
            .iter()
            .cloned()
            .try_collect()
            .expect("participants are unique");
        let _ = self.oracle.manager().track(epoch.get(), participants);
        let subchannel = epoch.get();
        let vote = self
            .votes
            .register(subchannel)
            .await
            .expect("vote muxer runs");
        let certificate = self
            .certificates
            .register(subchannel)
            .await
            .expect("certificate muxer runs");
        let resolver = self
            .resolvers
            .register(subchannel)
            .await
            .expect("resolver muxer runs");
        let partition = Cluster::<P>::partition(self.idx, epoch);
        let reported = Arc::new(Mutex::new(ReportedArtifacts::default()));
        *self.node.engine.lock() = Some((epoch, partition.clone(), reported.clone()));
        let reporter = FinalizationTap::new(
            DurabilityTap::new(
                self.marshaled.clone(),
                Some((signer_of::<P>(&scheme), reported)),
            ),
            self.finalized.clone(),
        );
        let settings = EngineSettings::from_knobs(&self.knobs);
        let engine = Engine::new(
            wrap_context(
                context.child("engine").with_attribute("epoch", epoch),
                &partition,
            ),
            config::Config {
                blocker: self.oracle.control(self.participants[self.idx].clone()),
                scheme,
                elector: P::elector(self.term_length, self.optimistic_views),
                automaton: self.observed.clone(),
                relay: self.marshaled.clone(),
                reporter,
                partition,
                mailbox_size: sizes::mailbox(NZUsize!(1024)),
                epoch,
                floor: Floor::Genesis(floor),
                leader_timeout: knobs::leader_timeout(NonZeroDuration::new_panic(
                    self.knobs.leader_timeout(),
                )),
                certification_timeout: self.knobs.certification_timeout(),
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
                forward: self.forwarding,
                track_historical_votes: settings.track_historical_votes,
            },
        );
        self.node.entered.lock().insert(epoch);
        self.cluster_epoch.fetch_max(epoch.get(), Ordering::Relaxed);
        engine.start(vote, certificate, resolver)
    }

    async fn run(mut self, context: deterministic::Context) {
        let next = self
            .mailbox
            .get_processed()
            .await
            .map_or(Height::zero(), |processed| processed.height().next());
        let mut epoch = self
            .epocher
            .containing(next)
            .expect("the epocher covers every height")
            .epoch();
        if epoch.get() > MAX_EPOCHS {
            epoch = Epoch::new(MAX_EPOCHS);
        }
        let mut held: Option<Exact> = None;
        loop {
            let engine = self.start_engine(&context, epoch).await;
            #[cfg(test)]
            let engine = plant::task(&context, self.idx, plant::Actor::Epoch, engine);
            let mut engine = engine;
            if let Some(ack) = held.take() {
                ack.acknowledge();
            }
            if self.prune
                && let Some(previous) = epoch.previous()
            {
                let last = self.last(previous);
                while self
                    .mailbox
                    .get_processed()
                    .await
                    .is_none_or(|processed| processed.height() < last)
                {
                    context.sleep(POLL).await;
                }
                prune_below::<P, _>(
                    &context,
                    &self.mailbox,
                    &self.node.stores,
                    self.idx,
                    last,
                    &self.stack,
                )
                .await;
            }
            let (closed, ack) = loop {
                #[cfg(test)]
                if plant::at_boundary(self.idx) {
                    while self.boundaries.is_empty() {
                        select! {
                            vote = self.vote_backup.recv() => {
                                hint::<P, _>(&self.mailbox, epoch, self.last(epoch), vote);
                            },
                            certificate = self.certificate_backup.recv() => {
                                hint::<P, _>(&self.mailbox, epoch, self.last(epoch), certificate);
                            },
                            _ = context.sleep(POLL) => {},
                        }
                    }
                    engine.abort();
                    engine = context.child("planted_end").spawn(|_| async {});
                    context.sleep(POLL).await;
                }
                // The orchestrator ends with its epoch's engine, so the storage
                // oracle judges that end on a storage victim and the liveness
                // check on every other honest node. The select is biased, so an
                // engine that ended wins over a boundary that is also ready.
                let engine_ended = async {
                    let _ = (&mut engine).await;
                };
                select! {
                    _ = engine_ended => return,
                    delivery = self.boundaries.recv() => match delivery {
                        Some((closed, _, ack)) => break (closed, ack),
                        // The storage oracle judges the stop of a victim's marshal.
                        None if self.storage_victim => return,
                        None => panic!("the marshal reporter outlives the orchestrator"),
                    },
                    vote = self.vote_backup.recv() => {
                        hint::<P, _>(&self.mailbox, epoch, self.last(epoch), vote);
                    },
                    certificate = self.certificate_backup.recv() => {
                        hint::<P, _>(&self.mailbox, epoch, self.last(epoch), certificate);
                    },
                }
            };
            assert_eq!(
                closed, epoch,
                "node{} was delivered the boundary of epoch {closed} while in epoch {epoch}",
                self.idx
            );
            // The boundary delivery is unacknowledged, so marshal still holds
            // the boundary block: its commitment is the next epoch's anchor.
            let Some(commitment) = self.commitment_at(self.last(closed)).await else {
                // The storage oracle judges the stop of a victim's marshal.
                assert!(
                    self.storage_victim,
                    "node{} holds no block at the boundary of epoch {closed} it was delivered",
                    self.idx
                );
                return;
            };
            let next = epoch.next();
            self.node.anchors.lock().insert(next, commitment);
            engine.abort();
            let _ = (&mut engine).await;
            epoch = next;
            held = Some(ack);
        }
    }
}

/// Starts Byzantine validator `leader`: one coding disrupter per epoch on that
/// epoch's subchannels, started once an honest node entered the epoch. The
/// disrupter of a stale epoch above zero signs with the scheme of the epoch
/// before and names that epoch in its rounds. The disrupter of epoch 0 also holds
/// `shards`, the shard channel of the Byzantine node `leader`, with the faults
/// of `input` drawn from `rng`, proposes on the views `leader` leads, and
/// records into `log`.
#[allow(clippy::too_many_arguments)]
async fn start_byzantine<P>(
    context: deterministic::Context,
    leader: usize,
    schemes: Vec<SchemeOf<P>>,
    input: MarshalDisrupterInput,
    stale: Vec<bool>,
    cluster_epoch: Arc<AtomicU64>,
    shards: coding_disrupter::MarshalNetwork<P>,
    mut rng: FuzzRng,
    log: Arc<Mutex<LeaderLog<P>>>,
    channels: commonware_consensus_fuzz_core::NetworkChannels<PublicKeyOf<P>>,
) where
    P: MultiEpochSimplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let (vote, certificate, resolver) = channels;
    let (mux, mut votes) = Muxer::new(context.child("vote_mux"), vote.0, vote.1);
    mux.start();
    let (mux, mut certificates) = Muxer::new(
        context.child("certificate_mux"),
        certificate.0,
        certificate.1,
    );
    mux.start();
    let (mux, mut resolvers) = Muxer::new(context.child("resolver_mux"), resolver.0, resolver.1);
    mux.start();
    let mut shards = Some(shards);
    context.child("byzantine").spawn(move |context| async move {
        let mut next = 0u64;
        loop {
            let highest = cluster_epoch.load(Ordering::Relaxed);
            while next <= highest.min(MAX_EPOCHS) {
                let index = usize::try_from(next).expect("epoch fits in usize");
                let (epoch, scheme) = if next > 0 && stale[index] {
                    reach::record(STALE);
                    (Epoch::new(next - 1), schemes[index - 1].clone())
                } else {
                    (Epoch::new(next), schemes[index].clone())
                };
                let vote = votes.register(next).await.expect("vote muxer runs");
                let certificate = certificates
                    .register(next)
                    .await
                    .expect("certificate muxer runs");
                let resolver = resolvers.register(next).await.expect("resolver muxer runs");
                let faults = match shards.take() {
                    Some(shards) => CodingFaults {
                        epoch,
                        shards: Some((
                            shards,
                            Box::new(led_by::<P>(&scheme, input.term_length, leader)),
                        )),
                        rng: FuzzRng::new(rng.next_u64().to_le_bytes().to_vec()),
                        forged_height: input.height_offset != HeightOffset::Zero,
                        log: log.clone(),
                        burst: ShardBurst::select(&input.raw_bytes),
                    },
                    None => CodingFaults {
                        epoch,
                        rng: FuzzRng::new(rng.next_u64().to_le_bytes().to_vec()),
                        ..CodingFaults::none()
                    },
                };
                drop(coding_disrupter::start::<P>(
                    context.child("disrupter").with_attribute("epoch", next),
                    scheme,
                    input.strategy,
                    input.required_containers,
                    vote,
                    certificate,
                    resolver,
                    faults,
                    0,
                    None,
                ));
                next += 1;
            }
            context.sleep(POLL).await;
        }
    });
}

/// Runs one multi-epoch case on the coding marshal (see the module
/// documentation).
fn run_coding_multi_epoch<P>(input: MarshalMultiEpochInput) -> Outcome
where
    P: MultiEpochSimplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let _reach = reach::RunLog::start();
    coding_disrupter::reset_records();
    coding_disrupter::reset_burst_stats();
    reset_encode_ledger();
    let committee = committee::armed();
    let base = input.base.clone();
    let target = input.target_height();
    let epocher = input.epocher();
    let rng = FuzzRng::new(base.raw_bytes.clone());
    let scale = hetero::armed().window_scale(base.term_length, hetero::base(&base));
    let _sizes = sizes::arm(&base.raw_bytes);
    let _storage_io = storage_io::arm(&base.raw_bytes);
    let storage_faults = !storage_io::armed().is_mild();
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_catch_panics(storage_faults)
        .with_timeout(Some(
            FAULT_PHASE
                + scale.scale_window(MAX_POST_GST_WINDOW)
                + progress::DEADLINE_MARGIN
                + if storage_faults {
                    storage_io::STORAGE_IO_EXTRA
                } else {
                    Duration::ZERO
                },
        ));
    modes::record_marshal_disrupter_modes(&input.base);
    modes::record_disrupter_stack::<P>(modes::Variant::Coding);
    modes::record_multi_epoch(&input);
    modes::record_armed_faults();
    let crash = crash::armed().map(|crash| {
        let mut plan = crash.plan(&base.partition);
        plan.lead_in %= target.get();
        plan
    });
    let liveness = liveness(&input);
    let _suspend = crash
        .is_some()
        .then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));
    #[cfg(test)]
    let shared_namespace = seams::shared_namespace();
    #[cfg(not(test))]
    let shared_namespace = false;

    // Every run crosses an epoch boundary, and each epoch has its disrupter.
    let trace_profile = TraceProfile {
        all_honest: false,
        single_epoch: false,
    };

    let executor = deterministic::Runner::new(cfg);
    let outcome = trace_oracle::start(trace_profile, executor, |mut context| async move {
        let (participants, _) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            committee.n,
        );
        let shared = Shared::default();
        let schemes: Vec<Vec<SchemeOf<P>>> = (0..=MAX_EPOCHS)
            .map(|epoch| {
                let namespace = if shared_namespace {
                    epoch_namespace(Epoch::zero())
                } else {
                    epoch_namespace(Epoch::new(epoch))
                };
                P::epoch_schemes(&participants, &namespace, &shared)
            })
            .collect();

        // The storage plan of the crash victim, in force before it is built.
        let mut faults = crash.and_then(|plan| {
            Faults::start(
                plan.victim,
                storage_io::multi_epoch_prefixes(&participants[plan.victim], plan.victim),
                &base.raw_bytes,
            )
        });

        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        if base.degraded_network {
            degrade::<P>(&mut oracle, &participants, base.degraded_victim).await;
        }
        if let Some(partition) = base.partition.set_partition()
            && crash.is_none()
        {
            apply_partition(&oracle, &participants, Some(partition), &LINK).await;
        }
        // The armed congestion's limits start here, once the baseline links are
        // in place, or at the crash's cut in a crash run.
        if crash.is_none() {
            congestion::apply_armed(&oracle, &participants).await;
        }
        slow::spells(&context, &oracle, &participants);

        let genesis = coding_genesis::<P>(participants[0].clone());
        let genesis_digest = genesis.inner().digest();
        let block_contexts = BlockContextRegistry::<CodingCtx<P>>::default();
        block_contexts.record(genesis_digest, genesis.inner().context());
        let mut fault_rng = FuzzRng::new(base.raw_bytes.clone());
        // The sampled table is drawn either way, so the draws below keep their
        // samples.
        let sampled = FaultyConfig::new(&mut fault_rng, 0, base.term_length);
        let faulty_config = match base.application {
            ApplicationChoice::AlwaysAccept => sampled,
            ApplicationChoice::Faulty => {
                FaultyConfig::rejecting_term_ends(MAX_TWINS_ROUNDS, base.term_length)
            }
        };
        let shards_mailbox_size = sample_shards_mailbox_size(&mut fault_rng);
        let rejects = CodingApp::<P>::rejects;
        let stack: Arc<str> = format!(
            "multi_epoch epoch_length={} boundaries={} post_boundary_blocks={} prune={} \
             application={} marshal=coding shards_mailbox_size={shards_mailbox_size}",
            input.epoch_length,
            input.boundaries,
            input.post_boundary_blocks,
            input.prune_completed_epochs,
            base.application,
        )
        .into();
        let cluster = CodingCluster::<P> {
            participants: participants.clone(),
            schemes: schemes.clone(),
            epocher: epocher.clone(),
            genesis: genesis.clone(),
            block_contexts: block_contexts.clone(),
            log: FinalizedLog::default(),
            finalized: HonestFinalizations::default(),
            stack: stack.clone(),
            input: input.clone(),
            faulty_config,
            shards_mailbox_size,
            cluster_epoch: Arc::new(AtomicU64::new(0)),
            max_pending_acks: sizes::max_pending_acks(MAX_PENDING_ACKS),
            certification_agreement: CertificationAgreementInvariant::coding(
                stack.clone(),
                base.term_length,
            ),
            header_mismatch: (0..participants.len())
                .map(|_| {
                    HeaderMismatchInvariant::coding(
                        base.application,
                        faulty_config,
                        rejects,
                        block_contexts.clone(),
                        stack.clone(),
                    )
                })
                .collect(),
            probe_input: format!("{input:?}").into(),
            nodes: (0..participants.len()).map(|_| CodingNode::new()).collect(),
        };

        let leader_log = Arc::new(Mutex::new(LeaderLog::<P>::default()));
        let mut disrupter_rng = Some(fault_rng);
        let mut honest: Vec<usize> = Vec::new();
        let mut honest_shards = Vec::new();
        let mut victim_task = None;
        // The tasks of every honest node the liveness check watches: neither
        // a Byzantine slot nor a storage plan's victim.
        let live = HonestTasks::default();
        for (idx, validator) in participants.iter().enumerate() {
            if committee::byzantine(committee).contains(&idx) {
                let control = oracle.control(validator.clone());
                let (shard_sender, shard_receiver) = control
                    .register(2, TEST_QUOTA)
                    .await
                    .expect("byzantine shard channel registration failed");
                let shards = (
                    shard_sender,
                    clog::wrap(&context, validator, shard_receiver),
                );
                let channels =
                    register_engine_networks::<P>(&context, &oracle, validator.clone()).await;
                let byzantine = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                let stale = byzantine_stale_draws(&base.raw_bytes, idx);
                #[cfg(test)]
                let stale = seams::stale(stale);
                // The first Byzantine node takes the run's fault stream, every
                // other one a stream of its own.
                let rng = match disrupter_rng.take() {
                    Some(rng) => rng,
                    None => committee::salted(&base.raw_bytes, idx),
                };
                start_byzantine::<P>(
                    byzantine,
                    idx,
                    schemes.iter().map(|by| by[idx].clone()).collect(),
                    base.clone(),
                    stale,
                    cluster.cluster_epoch.clone(),
                    shards,
                    rng,
                    leader_log.clone(),
                    channels,
                )
                .await;
                continue;
            }
            let shards = match crash.filter(|plan| plan.victim == idx) {
                Some(plan) => {
                    let (task, parent) = node_task(&context).await;
                    let (_, shards, tasks) = cluster
                        .start_honest(&mut oracle, &parent, idx, plan.ack_delay)
                        .await;
                    match &faults {
                        Some(faults) => faults.started(&context, tasks.into_storage()),
                        None => live.watch(idx, tasks),
                    }
                    victim_task = Some(task);
                    shards
                }
                None => {
                    let (_, shards, tasks) = cluster
                        .start_honest(&mut oracle, &context, idx, Duration::ZERO)
                        .await;
                    live.watch(idx, tasks);
                    shards
                }
            };
            honest.push(idx);
            honest_shards.push((idx, shards));
        }
        let apps: Vec<_> = honest
            .iter()
            .map(|idx| (*idx, cluster.nodes[*idx].application.clone()))
            .collect();
        clog::open_when(&context, || {
            let (clock, apps) = (context.child("clog_progress"), apps.clone());
            async move {
                while !apps.iter().any(|(_, app)| highest_delivered(app) > 0) {
                    clock.sleep(POLL).await;
                }
            }
        });

        // RB-2 judges the blocks each incarnation's shard engine held when its
        // finalize vote was logged, in a forged-height run; a crash freezes the
        // victim's engine and its restart installs the next incarnation.
        let engines = honest_shards.len();
        let held = Arc::new(Mutex::new(HeldBlocks::new(honest_shards)));
        if base.height_offset != HeightOffset::Zero {
            spawn_held_blocks::<P>(&context, leader_log.clone(), held.clone());
        }

        let hold_to_gst = crash.is_some() || slow::slowed_run();
        let gst = context.current() + FAULT_PHASE;
        let mut restarts = Vec::new();
        if let (Some(plan), Some(task)) = (crash, victim_task) {
            let idx = plan.victim;
            let node = cluster.nodes[idx].clone();
            let deadline = context.current() + crash::MAX_START;
            while highest_delivered(&node.application) < plan.lead_in
                && context.current() < deadline
            {
                context.sleep(POLL).await;
            }
            let mailbox = node.mailbox.lock().take().expect("the victim is running");
            let before = Observed::read(&context, &mailbox, &node.application, idx, &stack).await;
            // Every honest node runs until the harness drops its handle to the
            // victim's mailbox.
            live.check();
            drop(mailbox);
            congestion::apply_armed(&oracle, &participants).await;
            apply_partition(&oracle, &participants, Some(&plan.cut), &LINK).await;
            channel_cut::activate::<PublicKeyOf<P>>(&context);
            context.sleep(plan.isolate).await;
            // The shard checks judge the victim's first incarnation now: RB-2
            // on the holds of its shard engine, frozen first, the others on
            // its metrics, which go with its tasks. A crash can come before the
            // first decode, so RD-1 here needs no sample.
            let frozen = held.lock().freeze(idx);
            let log = leader_log.lock().clone();
            check_eviction::<P>(&context, &frozen, &log).await;
            check_shard_engines::<String>(
                &context,
                context.encode(),
                engines,
                coding_disrupter::check_no_dropped_shards_so_far,
                None,
            );
            #[cfg(test)]
            storage_io::seams::stray_panic(&context).await;
            if let Some(faults) = &faults {
                faults.before_crash(&context).await;
            }
            // Every honest node runs up to the planned crash.
            live.check();
            live.forget(idx);
            task.abort();
            let _ = task.await;
            let record = node.engine.lock().take();
            if let Some((epoch, partition, reported)) = record {
                let scheme = &schemes[usize::try_from(epoch.get()).expect("epoch fits")][idx];
                let journaled = journaled_votes_with_digest::<SchemeOf<P>, CommitmentOf<P>>(
                    context.child("crash"),
                    scheme,
                    &partition,
                    0,
                )
                .await;
                check_reported_durable(&participants[idx], &reported.lock(), &journaled);
            }
            reschedule().await;
            if let Some(faults) = faults.as_mut() {
                faults
                    .flip(&context, async |partition, read| {
                        let epoch = partition.rsplit_once("-e")?.1.parse::<usize>().ok()?;
                        let records =
                            try_journaled_votes_with_digest::<SchemeOf<P>, CommitmentOf<P>>(
                                context
                                    .child("storage_io")
                                    .with_attribute("partition", partition),
                                schemes.get(epoch)?.get(idx)?,
                                partition,
                                read,
                            )
                            .await;
                        Some(records.map_err(|error| format!("{error:?}")))
                    })
                    .await;
            }
            crash::note_crash(highest_delivered(&node.application) > 0);
            let stores = node.stores.clone();
            #[cfg_attr(not(test), allow(unused_mut))]
            let mut at_crash = before.claiming(
                |height| stores.durable_finalization(height),
                &node.application,
                cluster.max_pending_acks,
            );
            #[cfg(test)]
            let plant = super::super::runner::seams::take_crash_plant();
            #[cfg(test)]
            at_crash.plant(plant);
            context.sleep(plan.down).await;
            // Every incarnation that starts, also one that a storage plan
            // stops again, continues the delivery log.
            let mut incarnations = Vec::new();
            let mut start = async |parent: &deterministic::Context| {
                let delivered = node.application.delivered();
                let at = delivered.len();
                let bracket = at_crash.bracket_after(incarnations.last(), &delivered);
                let ((from, processed), shards, tasks) = cluster
                    .start_honest(&mut oracle, parent, idx, Duration::ZERO)
                    .await;
                #[cfg(test)]
                let from = super::super::runner::seams::recovered(plant, &incarnations, from);
                incarnations.push(Recovery {
                    restart: Restart { at, from },
                    bracket,
                    processed,
                });
                (shards, tasks)
            };
            let restarted = match faults.as_ref() {
                Some(faults) if faults.down() => Restarted::Down,
                Some(faults) => {
                    faults
                        .restart(&context, async |parent| {
                            let (up, tasks) = start(parent).await;
                            (up, tasks.into_storage())
                        })
                        .await
                }
                None => {
                    let (_task, parent) = node_task(&context).await;
                    let (up, tasks) = start(&parent).await;
                    live.watch(idx, tasks);
                    Restarted::Up(up)
                }
            };
            if let Restarted::Up(shards) = restarted {
                if faults.as_ref().is_none_or(Faults::checks_restart) {
                    let mailbox = node
                        .mailbox
                        .lock()
                        .clone()
                        .expect("the restarted node is running");
                    at_crash
                        .check_retained(idx, &incarnations, &mailbox, || stores.floors(), &stack)
                        .await;
                }
                // The new shard engine starts with an empty cache, so RB-2
                // judges it only on votes logged from now on.
                let first_vote = leader_log.lock().finalized.len();
                held.lock().install(idx, shards, first_vote);
                fault_budget::healed(idx, Fault::Crashed);
            }
            if !incarnations.is_empty() {
                restarts.push((idx, restarts_of(&incarnations)));
            }
            if let Some(faults) = &faults {
                faults.check();
            }
        }
        // A flip that changed the victim's storage checks safety only.
        let liveness = match &faults {
            Some(faults) if faults.safety_only() => {
                faults.enter_safety_only();
                Liveness::SafetyOnly
            }
            _ => liveness,
        };
        // The victim, when it stays down to the end.
        let down = || {
            faults
                .as_ref()
                .filter(|faults| faults.down())
                .and(crash)
                .map(|plan| plan.victim)
        };

        let finish = async || {
            if let Some(faults) = &faults {
                faults.settle().await;
                faults.check();
            }
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            // Coding verifies the context a block embeds, so every delivery
            // answers for the application's verdict on it.
            invariants::check_all_blocks(
                &apps,
                genesis_digest,
                Height::zero(),
                &restarts,
                &|context| rejects(base.application, faulty_config, context),
                Some(&stack),
            );
            invariants::check_finalized_delivery(&apps, &cluster.finalized, &cluster.log, &stack);
            // Every proposer of a committee without a Byzantine validator
            // registers the context of each block it builds.
            if committee::byzantine(committee).is_empty() {
                invariants::check_block_contexts_registered(&cluster.header_mismatch);
            }
            invariants::check_network_blocks(&oracle, &participants, |index| {
                honest.contains(&index)
            })
            .await;
            for (idx, app) in &apps {
                let mailbox = cluster.nodes[*idx].mailbox.lock().clone();
                let Some(mailbox) = mailbox.filter(|_| down() != Some(*idx)) else {
                    continue;
                };
                let provider = MultiEpochProvider::new(schemes.iter().map(|by| by[*idx].clone()));
                let heights: BTreeSet<Height> = app
                    .delivered()
                    .into_iter()
                    .map(|(height, _)| height)
                    .collect();
                check_epoch_certificates::<P, _>(
                    *idx, &mailbox, &heights, &epocher, &provider, &stack,
                )
                .await;
            }
            // The victim may have stopped while the reads above ran: settle it
            // before reading which shard engines are left.
            if let Some(faults) = &faults {
                faults.settle().await;
                faults.check();
            }
            // A metrics read is an auditor event, so the shard checks run after
            // the last read of the run's state.
            let state = context.auditor().state();
            let down = down();
            let up: Vec<PublicKeyOf<P>> = honest
                .iter()
                .filter(|idx| down != Some(**idx))
                .map(|idx| participants[*idx].clone())
                .collect();
            check_shard_engines(
                &context,
                context.encode(),
                engines - usize::from(down.is_some()),
                end_shard_check(&up),
                Some(&up),
            );
            let log = leader_log.lock().clone();
            let installed = held.lock().installed();
            #[cfg(test)]
            storage_io::seams::stray_panic_for(
                &context,
                storage_io::seams::Plant::StrayInEndChecks,
            )
            .await;
            for engine in installed.iter().filter(|engine| down != Some(engine.node)) {
                check_eviction::<P>(&context, engine, &log).await;
            }
            // A task that fails in the reads above is judged here.
            if let Some(faults) = &faults {
                faults.end().await;
                faults.check();
            }
            // Every honest node runs up to the end of the run.
            live.check();
            Outcome {
                target,
                checked: liveness == Liveness::Checked,
                epochs: honest
                    .iter()
                    .map(|idx| (*idx, cluster.nodes[*idx].highest_epoch()))
                    .collect(),
                delivered: apps
                    .iter()
                    .map(|(idx, app)| (*idx, highest_delivered(app)))
                    .collect(),
                state,
                #[cfg(test)]
                end: commonware_utils::SystemTimeExt::epoch(&context.current()),
            }
        };
        let driver = MultiEpochDriver::<P, _, _> {
            oracle: &oracle,
            participants: &participants,
            apps: &apps,
            target: target.get(),
            liveness,
            gst: hold_to_gst.then_some(gst),
            epocher: &epocher,
            boundaries: input.boundaries,
            scale,
            stack: &stack,
            #[cfg(test)]
            isolate: None,
            finish,
        };
        progress::run_three_phase(&context, &oracle, &participants, driver).await
    });
    record_lowest_epoch(&outcome.epochs);
    outcome
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            super::runner::{
                ACTOR_LIVENESS, ShardSite,
                seams::{self as runner_seams, Event, ShardPlant},
            },
            seams,
            tests::{boundary_crash, decode, envelope, failure, input},
        },
        *,
    };
    use commonware_consensus::simplex::marshal::mocks::harness::NUM_VALIDATORS;
    use commonware_consensus_fuzz_core::{BYZANTINE_IDX, N4F0C4, N4F1C3, reach::labels::oracle};

    type Mock = SimplexCertificateMock;

    /// The coding multi-epoch run of `input` without stacked faults.
    fn coding_run(input: MarshalMultiEpochInput) -> Report {
        fuzz_marshal_coding_multi_epoch::<Mock>(envelope(input, &[]))
    }

    /// The number of `LOWEST_EPOCH` labels at or above `epoch` the last run
    /// recorded.
    fn lowest_at_least(epoch: usize) -> u64 {
        LOWEST_EPOCH[epoch..]
            .iter()
            .map(|label| reach::count(label))
            .sum()
    }

    /// Planted control of the block-context check of a committee without a
    /// Byzantine validator: a refused block without its context fails the
    /// coding run.
    #[test]
    fn an_unregistered_refused_block_fails_an_n4f0c4_coding_run() {
        let _committee = committee::force(N4F0C4);
        let _planted = invariants::seams::plant_unregistered_refusal();
        let message = failure(|| {
            coding_run(input(2, 1, 1, false, vec![5; 16]));
        });
        assert!(
            message.starts_with(invariants::UNREGISTERED_BLOCK_CONTEXTS),
            "{message}"
        );
    }

    /// An unpruned run that crosses three boundaries checks liveness: every
    /// honest node delivers the target height in epoch 3 and enters it, and
    /// the run records the coding stack, the multi-epoch run and the lowest
    /// epoch every honest node entered.
    #[test]
    fn an_unpruned_coding_run_crosses_three_boundaries() {
        let report = coding_run(input(2, 3, 2, false, vec![5; 16]));
        assert!(report.checked, "{report}");
        assert_eq!(report.target, Height::new(7), "{report}");
        assert!(
            report.delivered.iter().all(|(_, height)| *height >= 7),
            "{report}"
        );
        assert!(report.lowest_epoch() >= Epoch::new(3), "{report}");
        for (label, count) in [
            (modes::VARIANT_CODING, 1),
            (modes::MULTI_EPOCH_RUN, 1),
            (oracle::SAFETY_MEASURED, 1),
            (oracle::LIVENESS_CHECKED, 1),
        ] {
            assert_eq!(
                reach::count(label),
                count,
                "{label}: {:?}",
                reach::snapshot()
            );
        }
        assert_eq!(lowest_at_least(3), 1, "{:?}", reach::snapshot());
        assert_eq!(reach::count(PRUNED), 0);
    }

    /// A run that prunes completed epochs checks safety only, and every
    /// prune a node asks for completes on both finalized stores.
    #[test]
    fn a_pruned_coding_run_prunes_its_completed_epochs() {
        let report = coding_run(input(2, 3, 2, true, vec![7; 16]));
        assert!(!report.checked, "{report}");
        assert_eq!(reach::count(oracle::LIVENESS_SAFETY_ONLY), 1);
        assert_eq!(reach::count(modes::MULTI_EPOCH_PRUNING), 1);
        assert!(reach::count(PRUNED) > 0, "{:?}", reach::snapshot());
    }

    /// A node whose orchestrator gets every boundary delivery late is still
    /// in the epoch it closes when the Byzantine node's disrupter of the next
    /// epoch, started once the first honest node entered it, sends on that
    /// epoch's subchannel: the late node hints marshal, and the run still
    /// checks liveness and reaches the target.
    #[test]
    fn a_node_late_at_its_boundaries_hints_marshal() {
        let _late = seams::late_boundaries_of(2);
        let report = coding_run(input(2, 3, 2, false, vec![5; 16]));
        assert!(report.checked, "{report}");
        assert!(
            report.delivered.iter().all(|(_, height)| *height >= 7),
            "{report}"
        );
        assert!(reach::count(HINTED) > 0, "{:?}", reach::snapshot());
    }

    /// The empty input and small inputs with and without pruning run without a
    /// panic.
    #[test]
    fn small_coding_inputs_run() {
        let _committee = committee::force(N4F1C3);
        fuzz_marshal_coding_multi_epoch::<Mock>(decode(&[]));
        fuzz_marshal_coding_multi_epoch::<Mock>(decode(&[3, 2, 1, 1]));
        fuzz_marshal_coding_multi_epoch::<Mock>(envelope(input(2, 3, 2, true, vec![7; 16]), &[]));
        fuzz_marshal_coding_multi_epoch::<Mock>(envelope(input(3, 2, 3, false, vec![8; 16]), &[]));
    }

    /// Two runs of the same input report the same run.
    #[test]
    fn coding_runs_are_deterministic() {
        let run = || coding_run(input(3, 2, 2, false, vec![3; 16]));
        assert_eq!(run(), run());
    }

    /// A boundary crash of node 1 under pruning, after it delivered a few
    /// heights.
    fn pruned_boundary_crash() -> crash::Crashed<MarshalMultiEpochInput> {
        crash::Crashed {
            inner: input(2, 3, 2, true, vec![13; 16]),
            crash: Some(crash::Crash {
                node: 1,
                start: clog::CLOG_STEP * 20,
                ..boundary_crash()
            }),
        }
    }

    /// A planted control of the order of the coding orchestrator's select: on
    /// an honest node other than the crash victim, the engine of the first
    /// epoch ends once the orchestrator holds the epoch's boundary, so the end
    /// and the boundary are both ready at its next select. The orchestrator
    /// ends, and the run fails before the crash.
    #[test]
    fn actor_liveness_fails_an_epoch_engine_that_ends_beside_its_coding_boundary() {
        let _off = super::super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        let input = input(2, 3, 2, false, vec![9; 16]);
        let victim = boundary_crash().plan(&input.base.partition).victim;
        let committee = committee::armed();
        let node = (committee::byzantine(committee).end..committee.n as usize)
            .find(|node| *node != victim)
            .expect("a committee holds two honest nodes");
        let _planted = plant::end(plant::Ended {
            node,
            actor: plant::Actor::EpochAtBoundary,
            after: Duration::ZERO,
        });
        let message = failure(|| {
            crash::Crashed {
                inner: input,
                crash: Some(boundary_crash()),
            }
            .run(run_coding_multi_epoch::<Mock>);
        });
        assert!(message.starts_with(ACTOR_LIVENESS), "{message}");
    }

    /// A planted control of the liveness check on the coding multi-epoch
    /// runner: the Simplex engine of the first epoch of an honest node other
    /// than the crash victim ends 200 ms after it started, which ends its
    /// orchestrator, so the run fails before the crash. The same run passes
    /// unplanted ([`coding_crashes_at_boundaries_run`]).
    #[test]
    fn actor_liveness_fails_an_ended_epoch_engine_before_a_coding_crash() {
        let _off = super::super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        let input = input(2, 3, 2, false, vec![9; 16]);
        let victim = boundary_crash().plan(&input.base.partition).victim;
        let committee = committee::armed();
        let node = (committee::byzantine(committee).end..committee.n as usize)
            .find(|node| *node != victim)
            .expect("a committee holds two honest nodes");
        let _planted = plant::end(plant::Ended {
            node,
            actor: plant::Actor::Epoch,
            after: Duration::from_millis(200),
        });
        let message = failure(|| {
            crash::Crashed {
                inner: input,
                crash: Some(boundary_crash()),
            }
            .run(run_coding_multi_epoch::<Mock>);
        });
        assert!(message.starts_with(ACTOR_LIVENESS), "{message}");
    }

    /// A crash at the boundary of epoch 0 and a crash under pruning, each
    /// without a storage plan, run and measure their safety.
    #[test]
    fn coding_crashes_at_boundaries_run() {
        let _off = super::super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        for crashed in [
            crash::Crashed {
                inner: input(2, 3, 2, false, vec![9; 16]),
                crash: Some(boundary_crash()),
            },
            pruned_boundary_crash(),
        ] {
            crashed.run(run_coding_multi_epoch::<Mock>);
            assert_eq!(reach::count(oracle::SAFETY_MEASURED), 1);
        }
    }

    /// Every forced storage plan runs a boundary crash, with and without
    /// pruning, without a panic.
    #[test]
    fn storage_io_coding_multi_epoch_crash_runs_pass() {
        for prune in [false, true] {
            for plan in super::super::super::storage_io::seams::plans() {
                let _forced = super::super::super::storage_io::seams::force(plan);
                crash::Crashed {
                    inner: input(2, 3, 2, prune, vec![9; 16]),
                    crash: Some(boundary_crash()),
                }
                .run(run_coding_multi_epoch::<Mock>);
                assert_eq!(
                    reach::count(oracle::SAFETY_MEASURED),
                    1,
                    "prune={prune} plan={plan}"
                );
            }
        }
    }

    /// Every engine above epoch 0 starting from a recorded boundary
    /// commitment, across a crash under pruning, runs without a panic.
    #[test]
    fn boundary_commitments_restart_pruned_coding_nodes() {
        let _planted = seams::use_anchors_only();
        pruned_boundary_crash().run(run_coding_multi_epoch::<Mock>);
        assert!(reach::count(ANCHOR_FALLBACK) > 0, "{:?}", reach::snapshot());
    }

    /// Control of the boundary-commitment fallback: the same run with every
    /// recorded commitment lost fails where an engine reads one.
    #[test]
    fn lost_boundary_commitments_fail_the_fallback() {
        let _planted = seams::use_anchors_only();
        let _lost = seams::lose_anchors();
        let message = failure(|| {
            pruned_boundary_crash().run(run_coding_multi_epoch::<Mock>);
        });
        assert!(
            message.starts_with("a node records the boundary commitment"),
            "{message}"
        );
    }

    /// Controls of the prune check on the coding stack: marshal forwarding
    /// every request as height zero, a store that removes nothing and a store
    /// that removes the boundary height each fail the run.
    #[test]
    fn broken_pruning_fails_the_coding_prune_check() {
        for plant in [
            seams::PrunePlant::Zero,
            seams::PrunePlant::NoOp,
            seams::PrunePlant::PastBoundary,
        ] {
            let _planted = seams::plant_prune(plant);
            let message = failure(|| {
                coding_run(input(2, 3, 2, true, vec![7; 16]));
            });
            assert!(
                message.starts_with("Invariant violation: completed_epochs_are_pruned"),
                "{plant:?}: {message}"
            );
        }
    }

    /// Control of the prune check above the prune height on the coding stack:
    /// a store that also loses a height above it fails the run. In this crash
    /// run a node's stores hold a height past the boundary when it prunes.
    #[test]
    fn a_height_lost_above_the_prune_fails_the_coding_prune_check() {
        let _planted = seams::plant_prune(seams::PrunePlant::LostAbove);
        let message = failure(|| {
            crash::Crashed {
                inner: input(2, 3, 2, true, vec![13; 16]),
                crash: Some(crash::Crash {
                    node: 1,
                    start: clog::CLOG_STEP * 10,
                    ..boundary_crash()
                }),
            }
            .run(run_coding_multi_epoch::<Mock>);
        });
        assert!(
            message.starts_with("Invariant violation: completed_epochs_are_pruned"),
            "{message}"
        );
    }

    /// Control of the epoch-certificate check on the coding stack: with one
    /// namespace for every epoch, a finalization verifies under the next
    /// epoch's scheme.
    #[test]
    fn one_namespace_for_every_epoch_fails_the_coding_certificate_check() {
        let _planted = seams::share_namespace();
        let message = failure(|| {
            fuzz_marshal_coding_multi_epoch::<Mock>(decode(&[]));
        });
        assert!(
            message.contains("finalizations_belong_to_their_epoch"),
            "{message}"
        );
    }

    /// Controls of the end shard checks on the coding stack: a decoded shard
    /// dropped at a full mailbox fails RD-1, a cache gauge above the record
    /// window fails RB-1, and a renamed decode counter fails RD-1 blind.
    #[test]
    fn planted_shard_faults_fail_the_coding_shard_checks() {
        for (plant, prefix) in [
            (ShardPlant::Dropped, "RD-1 violated"),
            (ShardPlant::OverWindow, "RB-1 violated"),
            (ShardPlant::NoDecodeSample, "RD-1 blind"),
        ] {
            let _planted = runner_seams::plant_shard_fault(plant, ShardSite::End);
            let message = failure(|| {
                coding_run(input(2, 1, 1, false, vec![5; 16]));
            });
            assert!(message.starts_with(prefix), "{plant:?}: {message}");
        }
    }

    /// A forged run's crash judges RB-2 on the victim's frozen shard engine
    /// at the crash and on every installed engine at the end, its restarted
    /// incarnation included.
    #[test]
    fn a_forged_coding_crash_run_judges_every_incarnation() {
        let _off = super::super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        let mut inner = input(2, 3, 2, false, vec![9; 16]);
        inner.base.height_offset = HeightOffset::ForgedRun;
        let _ = runner_seams::take_trace();
        crash::Crashed {
            inner,
            crash: Some(boundary_crash()),
        }
        .run(run_coding_multi_epoch::<Mock>);
        let judged: Vec<(usize, u32)> = runner_seams::take_trace()
            .into_iter()
            .filter_map(|event| match event {
                Event::EvictionJudged(_, node, incarnation, _) => Some((node, incarnation)),
                _ => None,
            })
            .collect();
        // The victim's first incarnation at the crash, then every honest
        // node's installed engine at the end, the victim's second.
        let victim = judged.first().expect("the crash judges its victim").0;
        let mut expected = vec![(victim, 0)];
        expected.extend(
            (0..NUM_VALIDATORS as usize)
                .filter(|idx| *idx != BYZANTINE_IDX)
                .map(|idx| (idx, u32::from(idx == victim))),
        );
        assert_eq!(judged, expected);
    }
}
