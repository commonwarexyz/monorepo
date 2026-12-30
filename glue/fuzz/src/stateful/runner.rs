//! Machinery shared by the two drivers: cluster setup, correct-node startup and
//! restart, the measurement point, and the run report.
//!
//! A run ends when every watched node has applied the required heights past the
//! last round its driver scripts (and past the post-heal target under I16), or
//! when its bounded window expires. Completion is keyed on application rather
//! than on delivery, because the database commitment I2 compares is written
//! only once the batch is applied. Safety-only runs stop cleanly at their
//! window; runs under `HealMode::Progress` fail with `I16 violated` when a
//! watched node misses its post-GST window, and checked Twins runs when a
//! correct node misses its post-prefix window.

#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
use super::net_faults;
use super::{
    NAMESPACE, NUM_IDENTITIES, PublicKey, Scheme,
    app::{Block, CorrectApp},
    backend::Backend,
    hosts::Hosts,
    invariants::{self, Counts, EngineObservations, RetentionWindow},
    knobs::{self, NodeSettings},
    liveness::LivenessOutcome,
    marshal::Marshal,
    reach,
    stack::{
        ElectorConfig, EngineConfig, PipelineConfig, SYNC_CONFIG, node_elector, register_channels,
        spawn_engine,
    },
    storage_io::{self, STRAY_PANIC, StorageFaults},
    tags::{self, RESTART_SCHEDULE_TAG},
};
use commonware_consensus::{
    simplex::{
        elector::RoundRobin,
        marshal::{ancestry::BlockProvider, core::Mailbox as MarshalMailbox},
    },
    types::{TermLength, View},
};
use commonware_cryptography::{Digestible, Sha256};
use commonware_glue::stateful::{PruneConfig, db::SyncEngineConfig};
use commonware_p2p::simulated::{
    Config as NetworkConfig, Link, Network as SimulatedNetwork, Oracle,
};
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
use commonware_runtime::Metrics as _;
use commonware_runtime::{Clock as _, Handle, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{
    FuzzRng, NZUsize, probability,
    sync::{Mutex, Once},
};
use rand::RngExt as _;
#[cfg(test)]
use std::cell::Cell;
use std::{
    collections::BTreeSet, fmt, marker::PhantomData, num::NonZeroUsize, panic, sync::Arc,
    time::Duration,
};

/// Environment variable enabling the per-run report.
pub(super) const REPORT_ENV: &str = "GLUE_FUZZ_LOG";

/// The prefix of the failure of a correct engine whose task ended although
/// the harness had not stopped it: one of its actors ended while its node
/// ran ([`CorrectEngine::check_running`]).
pub(crate) const ACTOR_LIVENESS: &str = "ACTOR-LIVENESS violated";

/// Every directed link stays up for the whole run. A driver that partitions the
/// network does so on channels, by splitting them or by narrowing whom one node
/// sends a message to by the view the message names, never by manipulating
/// links. Only the clogged database-adapter target changes links: its slow
/// plan slows them by time, never by view.
pub(crate) const LINK: Link = Link {
    latency: Duration::from_millis(10),
    jitter: Duration::from_millis(1),
    success_rate: probability!(1.0),
};

/// Why a run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every correct node applied its required heights past the scripted views.
    Suffix,
    /// The run's bounded timeout expired.
    Timeout,
    /// The twins generator produced no case, so nothing ran.
    NoCase,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suffix => f.write_str("suffix"),
            Self::Timeout => f.write_str("timeout"),
            Self::NoCase => f.write_str("no-case"),
        }
    }
}

/// What one run observed, so a run that measured nothing is never mistaken for
/// a run that found nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunReport {
    /// The driver that produced this run.
    pub target: &'static str,
    /// The database backend every node ran.
    pub database: &'static str,
    /// The marshal variant every node ran.
    pub marshal: &'static str,
    /// The per-run handoff decision and optimistic lookahead shared by all
    /// correct nodes.
    pub pipeline: PipelineConfig,
    /// Why the run stopped.
    pub outcome: Outcome,
    /// Explicit post-GST liveness outcome (checked or skipped with reason).
    pub liveness: LivenessOutcome,
    /// How much each check compared.
    pub counts: Counts,
}

impl RunReport {
    /// The report of a run that never started. `keyed` says whether its
    /// adapter's state is read back, its read-backs then counted as
    /// zero rather than absent.
    pub(super) const fn skipped(
        target: &'static str,
        database: &'static str,
        marshal: &'static str,
        pipeline: PipelineConfig,
        keyed: bool,
        outcome: Outcome,
        liveness: LivenessOutcome,
    ) -> Self {
        Self {
            target,
            database,
            marshal,
            pipeline,
            outcome,
            liveness,
            counts: Counts {
                correct_nodes: 0,
                chain_heights: 0,
                unlinked_anchors: 0,
                state_comparisons: 0,
                verdict_comparisons: 0,
                retention_checks: 0,
                prunes: 0,
                sync_starts: 0,
                synced_nodes: 0,
                restarts: 0,
                live_restarts: 0,
                fold_checks: if keyed { Some(0) } else { None },
                fold_keys: 0,
                prepared_handoffs: 0,
            },
        }
    }

    /// Whether every check compared something.
    pub const fn measured(&self) -> bool {
        self.counts.measured()
    }
}

impl fmt::Display for RunReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] database={} marshal={} {} outcome={} liveness={} correct_nodes={} \
             chain_heights={} unlinked_anchors={} state_comparisons={} verdict_comparisons={} \
             retention_checks={} prunes={} sync_starts={} synced_nodes={} restarts={} \
             live_restarts={} prepared_handoffs={} fold_checks={} fold_keys={}{}",
            self.target,
            self.database,
            self.marshal,
            self.pipeline,
            self.outcome,
            self.liveness,
            self.counts.correct_nodes,
            self.counts.chain_heights,
            self.counts.unlinked_anchors,
            self.counts.state_comparisons,
            self.counts.verdict_comparisons,
            self.counts.retention_checks,
            self.counts.prunes,
            self.counts.sync_starts,
            self.counts.synced_nodes,
            self.counts.restarts,
            self.counts.live_restarts,
            self.counts.prepared_handoffs,
            self.counts
                .fold_checks
                .map_or_else(|| "-".to_string(), |checks| checks.to_string()),
            self.counts.fold_keys,
            if self.measured() {
                ""
            } else if (Counts {
                fold_checks: None,
                ..self.counts
            })
            .measured()
            {
                " UNMEASURED (nothing was read back)"
            } else {
                " UNMEASURED (nothing was compared)"
            },
        )
    }
}

/// The tape of the run in flight, so the panic hook can name the reproducing
/// input.
static IN_FLIGHT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// The structured controls of the run in flight, for an input whose tape
/// does not determine the run on its own.
static CONTROLS: Mutex<String> = Mutex::new(String::new());

/// The restart events the run in flight drew from its tape, so the panic hook
/// can name them.
static RESTARTS: Mutex<String> = Mutex::new(String::new());

/// Every node's resolved engine settings in the run in flight
/// ([`knobs::resolved_summary`]), so the panic hook can name them.
static SETTINGS: Mutex<String> = Mutex::new(String::new());

/// Print the reproducing input before the process aborts.
///
/// The hook is installed ahead of libFuzzer's, which prints and aborts, so
/// anything queued after it would never reach the terminal.
fn install_input_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let controls = CONTROLS.lock().clone();
            if !controls.is_empty() {
                eprintln!("Panicked with input: {controls}");
            }
            let restarts = RESTARTS.lock().clone();
            if !restarts.is_empty() {
                eprintln!("Panicked with restarts: {restarts}");
            }
            let settings = SETTINGS.lock().clone();
            if !settings.is_empty() {
                eprintln!("Panicked with settings: {settings}");
            }
            let tape = IN_FLIGHT.lock().clone();
            if !tape.is_empty() {
                eprintln!("Panicked with raw_bytes: {tape:?}");
            }
            previous(info);
        }));
    });
}

/// A run report every driver produces: printable, and able to say whether the
/// run checked anything.
pub(crate) trait Reportable: fmt::Display {
    /// Whether the run's checks compared something.
    fn measured(&self) -> bool;

    /// Whether the run must be reported even when nobody asked for reports.
    fn unexpected(&self) -> bool {
        !self.measured()
    }
}

impl Reportable for RunReport {
    fn measured(&self) -> bool {
        Self::measured(self)
    }
}

/// Announce the run in flight and report the result the way a fuzz target does.
pub(crate) fn report<R: Reportable>(raw_bytes: &[u8], run: impl FnOnce() -> R) {
    report_input(&"", raw_bytes, run);
}

/// Like [`report`], for an input whose tape does not determine the run on its
/// own: `controls` describes the rest of the input, the engine settings
/// included, and is printed with the tape on a failure and beside every report
/// this prints. An empty description prints nothing. The run starts from
/// cleared reach counts ([`reach::reset`]), so they hold its labels alone.
pub(crate) fn report_input<R: Reportable>(
    controls: &impl fmt::Display,
    raw_bytes: &[u8],
    run: impl FnOnce() -> R,
) {
    install_input_panic_hook();
    let controls = controls.to_string();
    *CONTROLS.lock() = controls.clone();
    RESTARTS.lock().clear();
    SETTINGS.lock().clear();
    IN_FLIGHT.lock().clear();
    IN_FLIGHT.lock().extend_from_slice(raw_bytes);
    reach::reset();
    let report = run();

    // A run that measured nothing it should have is always reported, so it is
    // never silently counted as a run that found nothing.
    if report.unexpected() || std::env::var_os(REPORT_ENV).is_some() {
        if controls.is_empty() {
            eprintln!("{report}");
        } else {
            eprintln!("{report} {controls}");
        }
    }
}

/// Names the restart events the run in flight drew, so a failure prints them
/// beside its input.
pub(super) fn note_restarts(restarts: String) {
    *RESTARTS.lock() = restarts;
}

/// Names the resolved settings of the run in flight's nodes, so a failure
/// prints them beside its input. Returns `nodes`.
pub(super) fn note_settings<const N: usize>(nodes: [NodeSettings; N]) -> [NodeSettings; N] {
    *SETTINGS.lock() = knobs::resolved_summary(&nodes);
    nodes
}

/// [`note_settings`] for `nodes`, the nodes of identities `first` onward.
/// Returns `nodes`.
#[cfg(feature = "stateful-cert-mock-cluster-n7")]
pub(super) fn note_committee_settings(first: usize, nodes: Vec<NodeSettings>) -> Vec<NodeSettings> {
    *SETTINGS.lock() = knobs::resolved_summary_from(&nodes, first);
    nodes
}

/// The identities, network, and genesis block every driver starts from.
pub(super) struct Cluster<M: Marshal> {
    pub(super) participants: Arc<[PublicKey]>,
    pub(super) schemes: Vec<Scheme>,
    pub(super) oracle: Oracle<PublicKey, deterministic::Context>,
    pub(super) genesis: Block<M>,
}

/// Start the simulated network over `participants` with every directed link
/// up. Blocking a peer does not disconnect it, so a run keeps exploring after
/// a block.
pub(crate) async fn network(
    context: &deterministic::Context,
    participants: &[PublicKey],
) -> Oracle<PublicKey, deterministic::Context> {
    network_with(context, participants, LINK, NZUsize!(1)).await
}

/// Like [`network`], with every directed link under the conditions of `link`
/// and the network keeping the `tracked_peer_sets` newest peer sets. A run
/// whose engines track a new peer set per epoch needs more than one, so that
/// the initial set of every participant stays connected until that many
/// epochs have passed.
pub(crate) async fn network_with(
    context: &deterministic::Context,
    participants: &[PublicKey],
    link: Link,
    tracked_peer_sets: NonZeroUsize,
) -> Oracle<PublicKey, deterministic::Context> {
    network_sized(context, participants, link, tracked_peer_sets, 1024 * 1024).await
}

/// Like [`network_with`], with the network refusing a message of more than
/// `max_size` bytes: a sender that hands it a larger one panics.
pub(crate) async fn network_sized(
    context: &deterministic::Context,
    participants: &[PublicKey],
    link: Link,
    tracked_peer_sets: NonZeroUsize,
    max_size: u32,
) -> Oracle<PublicKey, deterministic::Context> {
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    let clogs = net_faults::clog_context(context);
    let (network, oracle) = SimulatedNetwork::new_with_peers(
        context.child("network"),
        NetworkConfig {
            max_size,
            max_peers_per_set: NZUsize!(participants.len()),
            disconnect_on_block: false,
            tracked_peer_sets,
        },
        participants.iter().cloned(),
    )
    .await;
    network.start();
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    net_faults::attach(clogs.as_ref(), participants);
    for (sender_index, sender) in participants.iter().enumerate() {
        for (receiver_index, receiver) in participants.iter().enumerate() {
            if sender == receiver {
                continue;
            }
            #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
            let link = net_faults::link(sender_index, receiver_index, &link);
            #[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
            let _ = (sender_index, receiver_index);
            oracle
                .add_link(sender.clone(), receiver.clone(), link.clone())
                .await
                .expect("link must be installed");
        }
    }
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    net_faults::spells(context, &oracle, participants);
    oracle
}

/// Derive the identities and their mock schemes, start the simulated network
/// with every directed link up, and build the shared genesis block.
pub(super) async fn setup<B: Backend, M: Marshal>(
    context: &mut deterministic::Context,
) -> Cluster<M> {
    setup_sized::<B, M>(context, NUM_IDENTITIES).await
}

/// [`setup`] over a validator set of `identities` identities.
pub(super) async fn setup_sized<B: Backend, M: Marshal>(
    context: &mut deterministic::Context,
    identities: u32,
) -> Cluster<M> {
    let fixture = commonware_consensus::simplex::mocks::scheme::fixture_with::<false, true, true, _>(
        context, NAMESPACE, identities,
    );
    let participants: Arc<[PublicKey]> = fixture.participants.clone().into();
    let oracle = network(context, &participants).await;
    #[cfg(test)]
    if let Some((blocker, blocked)) = super::backend::plant::blocks() {
        use commonware_p2p::Blocker as _;
        let mut control = oracle.control(participants[blocker].clone());
        commonware_p2p::block!(control, participants[blocked].clone(), "planted block");
    }

    // Every engine starts from the same block with no finalized floor.
    let genesis = Block::genesis(participants[0].clone(), B::initial());
    Cluster {
        participants,
        schemes: fixture.schemes,
        oracle,
        genesis,
    }
}

/// What a correct node runs with, kept across its restarts.
#[derive(Clone)]
pub(super) struct NodeConfig<EC> {
    pub(super) elector: EC,
    /// Periodic marshal and database pruning, or none.
    pub(super) prune: Option<PruneConfig>,
    /// The node's own settings: its knobs, the lookahead `elector` was built
    /// with, and the early handoff decision returned by
    /// `Application::prepare`.
    pub(super) settings: NodeSettings,
    /// Whether the workload writes the branch key.
    pub(super) branch_key: bool,
    /// Sync engine tuning.
    pub(super) sync: SyncEngineConfig,
    /// Request peer state sync at every start. The startup plan honours the
    /// request only until a sync completes.
    pub(super) state_sync: bool,
    /// The rollback partition of what this node sends, applied at every start,
    /// or none.
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    pub(super) rollback: Option<super::rollback::Filter>,
    /// The epochs of a multi-epoch run, kept across restarts, or none for one
    /// epoch spanning the run.
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    pub(super) epochs: Option<super::multi_epoch::Epochs>,
}

impl<EC> NodeConfig<EC> {
    /// A node that never state syncs, with pruning `prune`, the branch key of
    /// `pipeline`, its own `settings`, an `elector` built for them
    /// ([`node_elector`]), and the sync tuning of the run's size plan.
    pub(super) fn new(
        elector: EC,
        prune: Option<PruneConfig>,
        pipeline: PipelineConfig,
        settings: NodeSettings,
    ) -> Self {
        Self {
            elector,
            prune,
            settings,
            branch_key: pipeline.branch_key,
            sync: super::sizes::sync_config(SYNC_CONFIG),
            state_sync: false,
            #[cfg(feature = "stateful-cert-mock-rollback-db")]
            rollback: None,
            #[cfg(feature = "stateful-cert-mock-multi-epoch")]
            epochs: None,
        }
    }
}

impl NodeConfig<RoundRobin<Sha256>> {
    /// [`NodeConfig::new`] with the round-robin elector of `settings` over
    /// the run's `term_length` ([`node_elector`]).
    pub(super) fn round_robin(
        term_length: TermLength,
        prune: Option<PruneConfig>,
        pipeline: PipelineConfig,
        settings: NodeSettings,
    ) -> Self {
        Self::new(
            node_elector(term_length, &settings),
            prune,
            pipeline,
            settings,
        )
    }
}

/// One correct identity's engine, retained so a restart can rebuild it on the
/// same storage partitions under the same key.
///
/// An engine started in the runtime stops by an abort of its task; one
/// started on its node's host ([`Self::start_on`]) stops by a crash of that
/// host behind the crash barrier ([`Hosts::crash_now`]).
pub(super) struct CorrectEngine<B: Backend, M: Marshal, EC> {
    pub(super) engine: usize,
    identity: PublicKey,
    scheme: Scheme,
    partition: String,
    config: NodeConfig<EC>,
    pub(super) observations: EngineObservations,
    handle: Handle<()>,
    /// Whether the task of `handle` has ended.
    finished: bool,
    /// Whether the harness stopped the engine since it last started
    /// ([`Self::stop`]).
    stopped: bool,
    /// Whether the node had state from its current start when it last
    /// stopped ([`EngineObservations::live`]).
    live: bool,
    /// The hosts of the run, when the engine runs on its node's host.
    hosts: Option<Hosts>,
    backend: PhantomData<(B, M)>,
}

impl<B, M, EC> CorrectEngine<B, M, EC>
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    /// Start one correct identity's engine.
    pub(super) async fn start(
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        engine: usize,
        config: NodeConfig<EC>,
        observations: EngineObservations,
    ) -> Self {
        let identity = cluster.participants[engine].clone();
        let scheme = cluster.schemes[engine].clone();
        let partition = format!("engine-{engine}");
        let handle = spawn::<B, M, EC>(
            context,
            cluster,
            engine,
            &identity,
            &scheme,
            &partition,
            &config,
            &observations,
            None,
        )
        .await;
        Self {
            engine,
            identity,
            scheme,
            partition,
            config,
            observations,
            handle,
            finished: false,
            stopped: false,
            live: false,
            hosts: None,
            backend: PhantomData,
        }
    }

    /// [`Self::start`] on the host of node `engine` in `hosts`, so that the
    /// engine's stops crash its host.
    pub(super) async fn start_on(
        hosts: &Hosts,
        cluster: &Cluster<M>,
        engine: usize,
        config: NodeConfig<EC>,
        observations: EngineObservations,
    ) -> Self {
        let mut node =
            Self::start(&hosts.node(engine), cluster, engine, config, observations).await;
        node.hosts = Some(hosts.clone());
        node
    }

    /// The engine's signing scheme.
    pub(super) const fn scheme(&self) -> &Scheme {
        &self.scheme
    }

    /// Whether this engine's task has ended: stopped ([`Self::stop`]), or
    /// returned after one of the node's actors ended (`stack::spawn_engine`).
    /// Polls the task once and never waits.
    pub(super) fn is_finished(&mut self) -> bool {
        if !self.finished {
            self.finished = task_ended(&mut self.handle);
        }
        self.finished
    }

    /// Fails the run with [`ACTOR_LIVENESS`] when this engine's task ended
    /// although the harness has not stopped it since it last started, and
    /// first with a stray panic of the storage faults ([`require_running`]).
    /// The task ends only when one of the node's actors ends
    /// (`stack::spawn_engine`), and outside a stop on a storage failure an end
    /// of any engine fails the run. Polls the task once and never waits.
    pub(super) fn check_running(&mut self) {
        let ended = !self.stopped && self.is_finished();
        require_running(self.engine, ended, self.observations.max_applied());
    }

    /// Crash this engine without bringing it back. In the runtime: abort its
    /// task, unless it has ended, and wait until every task of it is gone, and
    /// with it every sync it started, so its partitions can reopen. On its
    /// host: wait out the host's plan on `context`'s clock, then crash the
    /// host behind the crash barrier, which stops every task of it at once and
    /// settles its storage under the plan.
    pub(super) async fn stop(&mut self, context: &deterministic::Context) {
        self.halt(context, false).await;
    }

    /// [`Self::stop`]; with `running`, the engine's task must still run when
    /// the crash comes, once its host's plan was waited out
    /// ([`Self::check_running`]).
    async fn halt(&mut self, context: &deterministic::Context, running: bool) {
        if let Some(hosts) = &self.hosts {
            hosts.plan(self.engine).wait(context).await;
        }
        if running {
            self.check_running();
        }
        self.live = self.observations.live();
        #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
        net_faults::check_ingress(
            || {
                self.hosts.as_ref().map_or_else(
                    || context.encode(),
                    |hosts| hosts.node(self.engine).encode(),
                )
            },
            &[self.engine],
            commonware_consensus_fuzz_core::ingress::Sample::Optional,
        );
        self.observations.note_stopped();
        self.stopped = true;
        if let Some(hosts) = &self.hosts {
            hosts.crash_now(self.engine);
            self.finished = true;
        } else if !self.finished {
            self.handle.abort();
            let _ = (&mut self.handle).await;
            self.finished = true;
        }
    }

    /// Bring this engine back on its retained storage after [`Self::stop`].
    /// On its host: restart the host on what its crash kept, under the next
    /// plan, start the engine on it, and track the validators again once its
    /// channels are registered ([`Hosts::track`]).
    pub(super) async fn resume(&mut self, context: &deterministic::Context, cluster: &Cluster<M>) {
        let restarted = self.hosts.as_ref().map(|hosts| hosts.restart(self.engine));
        self.handle = spawn::<B, M, EC>(
            restarted.as_ref().unwrap_or(context),
            cluster,
            self.engine,
            &self.identity,
            &self.scheme,
            &self.partition,
            &self.config,
            &self.observations,
            self.hosts.as_ref(),
        )
        .await;
        self.finished = false;
        self.stopped = false;
        self.observations.note_restart(self.live);
    }

    /// Crash this engine and bring it back on its retained storage.
    ///
    /// A restart reuses the identity's key, its channel registrations, and its
    /// storage partitions, so the rebuilt engine reconciles its database set
    /// against marshal's processed anchor and comes back with an empty pending
    /// map, forcing lazy recovery on its next proposal or verification.
    ///
    /// The engine's task must still run when the crash comes
    /// ([`Self::check_running`]): the crash of an engine that a storage
    /// failure may stop goes through [`StorageFaults`], which judges its end
    /// first, and never through here.
    pub(super) async fn restart(
        &mut self,
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        downtime: Duration,
    ) {
        self.halt(context, true).await;
        commonware_runtime::Clock::sleep(context, downtime).await;
        self.resume(context, cluster).await;
    }
}

/// Whether the task of `handle` has ended. Polls it once and never waits.
fn task_ended(handle: &mut Handle<()>) -> bool {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    handle.poll_sync(&mut cx).is_ready()
}

/// Fails the run with [`ACTOR_LIVENESS`] when the task of correct engine
/// `engine`, which applied heights up to `applied`, `ended` before the harness
/// stopped it. While a storage fault scope is in force, a panic its hook did
/// not let unwind fails the run first, with [`STRAY_PANIC`], as
/// [`StorageFaults::check_stray_panic`] does: such a panic can end an engine,
/// and the run reports the panic.
fn require_running(engine: usize, ended: bool, applied: u64) {
    if storage_io::current().is_some()
        && let Some(stray) = storage_io::take_stray_panic()
    {
        panic!("{STRAY_PANIC}: {stray}");
    }
    assert!(
        !ended,
        "{ACTOR_LIVENESS}: honest Glue engine {engine} exited early (max applied height \
         {applied})"
    );
}

/// Judges every engine of `nodes` with [`CorrectEngine::check_running`]: each
/// must still run unless the harness stopped it, and a stray panic of the
/// storage faults fails the run first. A driver calls it before a planned
/// crash and after its last await, before its runtime drops the tasks. On a
/// run with the storage faults `faults`, the victim of their plan is left to
/// them ([`storage_victim`]).
pub(super) fn check_engines_running<B, M, EC>(
    nodes: &mut [CorrectEngine<B, M, EC>],
    faults: Option<&StorageFaults>,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    let excused = faults.and_then(storage_victim);
    for node in nodes.iter_mut().filter(|node| Some(node.engine) != excused) {
        node.check_running();
    }
}

/// The victim of the storage fault plan of `faults`, if one is armed. The
/// storage faults judge its every end themselves
/// ([`StorageFaults::check_settled`]), and excuse one on a failure they
/// injected.
fn storage_victim(faults: &StorageFaults) -> Option<usize> {
    let plan = faults.plan();
    (!plan.is_mild()).then(|| plan.victim())
}

/// Registers the channels of node `engine` and spawns its engine on `context`.
/// A node restarted on its host of `rejoin` tracks the validators again
/// between the two ([`Hosts::track`]).
#[allow(clippy::too_many_arguments)]
async fn spawn<B, M, EC>(
    context: &deterministic::Context,
    cluster: &Cluster<M>,
    engine: usize,
    identity: &PublicKey,
    scheme: &Scheme,
    partition: &str,
    config: &NodeConfig<EC>,
    observations: &EngineObservations,
    rejoin: Option<&Hosts>,
) -> Handle<()>
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    let channels = register_channels(context, &cluster.oracle, identity).await;
    if let Some(hosts) = rejoin {
        hosts.track(engine).await;
    }
    let context = context.child("correct").with_attribute("index", engine);
    let engine_config = EngineConfig {
        identity: identity.clone(),
        scheme: scheme.clone(),
        elector: config.elector.clone(),
        genesis: cluster.genesis.clone(),
        partition_prefix: partition.to_string(),
        application: CorrectApp::<B, M>::new(
            cluster.genesis.clone(),
            observations.clone(),
            config.settings.handoff,
            config.branch_key,
        ),
        observations: observations.clone(),
        prune: config.prune,
        sync: config.sync,
        state_sync: config.state_sync,
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        epochs: config.epochs.clone(),
        knobs: config.settings.knobs,
    };
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    if let Some(filter) = &config.rollback {
        return spawn_engine::<B, M, _, _, _, _, _, _, _>(
            context,
            cluster.oracle.clone(),
            engine_config,
            filter.wire::<M>(channels, scheme),
        );
    }
    spawn_engine::<B, M, _, _, _, _, _, _, _>(
        context,
        cluster.oracle.clone(),
        engine_config,
        channels.whole(),
    )
}

/// The retention window a run's pruning configuration commits to, judged
/// against the genesis commitment's floor for the heights below it.
pub(super) fn retention_window<B: Backend, M: Marshal>(
    prune: Option<PruneConfig>,
    genesis: &Block<M>,
) -> RetentionWindow {
    RetentionWindow {
        heights: prune.map_or(u64::MAX, |config| {
            (super::sizes::max_pending_acks().get() + config.retained_qmdb_blocks) as u64
        }),
        initial_floor: B::prune_floor(&genesis.commitment),
    }
}

/// The downtimes a restart draws from, set against the engines' timers
/// (`stack.rs`): an instant reboot, two outages within one leader timeout, one
/// leader timeout, one certification timeout, an outage of several views, one
/// skip timeout, and one term-stall timeout.
pub(crate) const RESTART_DOWNTIMES: [Duration; 8] = [
    Duration::from_millis(0),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1_000),
    Duration::from_millis(2_000),
    Duration::from_millis(3_000),
];

/// The longest of [`RESTART_DOWNTIMES`], which the bounds of the restart phase
/// charge every restart.
pub(crate) const MAX_RESTART_DOWNTIME: Duration = Duration::from_millis(3_000);

#[cfg(test)]
thread_local! {
    /// The downtime every draw on this thread returns while a test forces
    /// one ([`force_downtime`]).
    static FORCED_DOWNTIME: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// The downtime `byte` draws: each entry of [`RESTART_DOWNTIMES`] for one byte
/// value in eight.
pub(crate) fn draw_downtime(byte: u8) -> Duration {
    #[cfg(test)]
    if let Some(forced) = FORCED_DOWNTIME.get() {
        return forced;
    }
    RESTART_DOWNTIMES[usize::from(byte) % RESTART_DOWNTIMES.len()]
}

/// Restores drawn downtimes when dropped.
#[cfg(test)]
pub(super) struct ForcedDowntime;

#[cfg(test)]
impl Drop for ForcedDowntime {
    fn drop(&mut self) {
        FORCED_DOWNTIME.set(None);
    }
}

/// Makes every downtime drawn on this thread `downtime` until the returned
/// guard drops, for tests: tape bytes reach a draw only through the mixing of
/// [`FuzzRng`], so no tape picks a downtime.
#[cfg(test)]
pub(super) fn force_downtime(downtime: Duration) -> ForcedDowntime {
    FORCED_DOWNTIME.set(Some(downtime));
    ForcedDowntime
}

/// One event of a [`restart_schedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RestartEvent {
    /// Drawn delay, converted by [`paced_restarts`] into one to four heights
    /// of victim progress.
    pub delay: Duration,
    /// Victim identity index in `0..nodes`.
    pub victim: usize,
    /// Simulated time the victim stays stopped between abort and restart.
    pub downtime: Duration,
}

/// Draw a restart schedule from the tape: three bytes per event, for its
/// delay, its victim, and its downtime ([`draw_downtime`]).
///
/// The events are executed one at a time by a single task, which is what
/// enforces that at most one correct identity is ever down.
pub(crate) fn restart_schedule(rng: &mut FuzzRng, count: u8, nodes: usize) -> Vec<RestartEvent> {
    (0..count)
        .map(|_| {
            let mut sample = [0u8; 3];
            rng.fill(&mut sample[..]);
            RestartEvent {
                delay: Duration::from_millis(50 + u64::from(sample[0] % 16) * 50),
                victim: usize::from(sample[1]) % nodes,
                downtime: draw_downtime(sample[2]),
            }
        })
        .collect()
}

/// The restart schedule of `count` events over the cluster's identities that
/// a run draws from its `tape`, through the tape's stream under
/// [`RESTART_SCHEDULE_TAG`].
pub(crate) fn tape_schedule(tape: &[u8], count: u8) -> Vec<RestartEvent> {
    restart_schedule(
        &mut tags::tagged(tape, RESTART_SCHEDULE_TAG),
        count,
        NUM_IDENTITIES as usize,
    )
}

/// Spawns one waiter per `(engine, observations, min_height)` entry, completing
/// once the node has applied at least `required` distinct heights in views
/// after `scripted_through` and, when `min_height` is `Some(target)`, applied
/// at least height `target`.
pub(super) fn spawn_height_waiters<'a>(
    context: &deterministic::Context,
    targets: impl IntoIterator<Item = (usize, &'a EngineObservations, Option<u64>)>,
    required: usize,
    scripted_through: View,
) -> Vec<Handle<()>> {
    targets
        .into_iter()
        .map(|(engine, observations, min_height)| {
            let mut applied = observations.subscribe_applied();
            context
                .child("waiter")
                .with_attribute("index", engine)
                .spawn(move |_| async move {
                    let mut heights = BTreeSet::new();
                    let mut max_seen = 0u64;
                    let done = |heights: &BTreeSet<_>, max_seen: u64| {
                        heights.len() >= required
                            && min_height.is_none_or(|target| max_seen >= target)
                    };
                    while !done(&heights, max_seen) {
                        match applied.recv().await {
                            Some((height, view)) => {
                                max_seen = max_seen.max(height.get());
                                if view > scripted_through {
                                    heights.insert(height);
                                }
                            }
                            None => std::future::pending().await,
                        }
                    }
                })
        })
        .collect()
}

/// One waiter per correct node, each completing once its node has applied the
/// required number of distinct heights in views after `scripted_through`.
///
/// `scripted_through` is the last view a driver scripts. Heights applied at or
/// before it do not count, which is what stops a run from finishing before its
/// scripted program has been played out: a driver that scripts three rounds
/// would otherwise be free to satisfy a one-height requirement in the first
/// view and never reach the second or third. A driver that scripts nothing
/// passes `View::zero()`, and then every applied height counts.
pub(super) fn waiters<B: Backend, M: Marshal, EC>(
    context: &deterministic::Context,
    nodes: &[CorrectEngine<B, M, EC>],
    required: usize,
    scripted_through: View,
) -> Vec<Handle<()>> {
    spawn_height_waiters(
        context,
        nodes
            .iter()
            .map(|node| (node.engine, &node.observations, None)),
        required,
        scripted_through,
    )
}

/// Check all end-of-run safety invariants (I9, I10, I13, I1-I3, I14) over the
/// correct nodes and return the comparison counts.
pub(super) fn check_invariants<B: Backend, M: Marshal, EC>(
    nodes: &[CorrectEngine<B, M, EC>],
    observations: &[EngineObservations],
    genesis: &Block<M>,
    prune: Option<PruneConfig>,
) -> Counts {
    let correct: Vec<(usize, &EngineObservations)> = nodes
        .iter()
        .map(|node| (node.engine, &node.observations))
        .collect();
    let (retention_checks, prunes) =
        invariants::check_retention(&correct, retention_window::<B, M>(prune, genesis));
    let (sync_starts, synced_nodes) = invariants::check_state_sync(&correct);
    invariants::check_durability_bracket(&correct, super::sizes::max_pending_acks().get());
    let (chain_heights, unlinked_anchors) =
        invariants::check_chain_of_blocks(&correct, genesis.digest());
    let state_comparisons = invariants::check_state_agreement(&correct);
    let verdict_comparisons = invariants::check_verdict_agreement(&correct);
    // I14 comes after I1-I3, so a state every correct node holds identically
    // wrong is told apart from one they disagree on.
    let (fold_checks, fold_keys) = invariants::check_state_fold(&correct);
    Counts {
        correct_nodes: correct.len(),
        chain_heights,
        unlinked_anchors,
        state_comparisons,
        verdict_comparisons,
        retention_checks,
        prunes,
        sync_starts,
        synced_nodes,
        restarts: observations.iter().map(EngineObservations::restarts).sum(),
        live_restarts: observations
            .iter()
            .map(EngineObservations::live_restarts)
            .sum(),
        fold_checks: B::READS_BACK.then_some(fold_checks),
        fold_keys,
        prepared_handoffs: correct.iter().map(|(_, obs)| obs.prepared_handoffs()).sum(),
    }
}

/// Assemble a [`RunReport`] from already-checked [`Counts`], and record the
/// oracles the run reached: its end-of-run safety checks, when they compared
/// something ([`Counts::measured`]), and its post-GST verdict `liveness`
/// ([`reach::record_oracles`]).
pub(super) fn build_report<B: Backend, M: Marshal>(
    target: &'static str,
    pipeline: PipelineConfig,
    outcome: Outcome,
    liveness: LivenessOutcome,
    counts: Counts,
) -> RunReport {
    reach::record_oracles(counts.measured(), &liveness);
    RunReport {
        target,
        database: B::NAME,
        marshal: M::NAME,
        pipeline,
        outcome,
        liveness,
        counts,
    }
}

/// Check the invariants over the correct nodes and report what was compared.
#[allow(clippy::too_many_arguments)]
pub(super) fn measure<B: Backend, M: Marshal, EC>(
    target: &'static str,
    pipeline: PipelineConfig,
    outcome: Outcome,
    liveness: LivenessOutcome,
    nodes: &[CorrectEngine<B, M, EC>],
    observations: &[EngineObservations],
    genesis: &Block<M>,
    prune: Option<PruneConfig>,
) -> RunReport {
    let counts = check_invariants(nodes, observations, genesis, prune);
    build_report::<B, M>(target, pipeline, outcome, liveness, counts)
}

/// The longest a scheduled restart waits for its victim's progress or for a
/// restarted engine's new start to be recorded: long enough for a node that has
/// just started, or has just restarted, to apply its next height without
/// hanging a stalled event.
pub(super) const MAX_RESTART_WAIT: Duration = Duration::from_secs(3);

/// Per-event poll and scheduling slack added when bounding [`paced_restarts`].
const RESTART_PHASE_EVENT_MARGIN: Duration = Duration::from_secs(1);

/// Worst-case simulated duration of a [`paced_restarts`] schedule of `restarts`
/// events. Each event waits at most [`MAX_RESTART_WAIT`] for victim progress,
/// stays down for at most [`MAX_RESTART_DOWNTIME`], waits at most
/// [`MAX_RESTART_WAIT`] in [`restart_observed_with`] for its new start to be
/// recorded, and gets [`RESTART_PHASE_EVENT_MARGIN`] of poll and scheduling
/// slack.
pub(super) fn latest_restart_phase(restarts: u8) -> Duration {
    (MAX_RESTART_WAIT * 2 + MAX_RESTART_DOWNTIME + RESTART_PHASE_EVENT_MARGIN)
        .saturating_mul(u32::from(restarts))
}

/// Milliseconds of a drawn restart delay per height the victim applies
/// before the restart: a delay of 50 ms to 800 ms waits for one to four new
/// heights.
pub(super) const DELAY_MS_PER_HEIGHT: u64 = 200;

/// The heights the victim of an event drawn with delay `delay` applies
/// before its restart ([`paced_restarts`]): `1 + (delay - 50 ms) / 200 ms`.
pub(super) fn paced_heights(delay: Duration) -> u64 {
    1 + (delay.as_millis() as u64).saturating_sub(50) / DELAY_MS_PER_HEIGHT
}

/// How often a progress wait reads the applied heights.
const PROGRESS_POLL: Duration = Duration::from_millis(10);

/// Waits until `reached` holds or `fallback` has passed, reading it every
/// [`PROGRESS_POLL`], and returns whether it held.
pub(super) async fn wait_for_progress(
    context: &deterministic::Context,
    fallback: Duration,
    mut reached: impl FnMut() -> bool,
) -> bool {
    let deadline = context.current() + fallback;
    loop {
        if reached() {
            return true;
        }
        let Ok(remaining) = deadline.duration_since(context.current()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        context.sleep(PROGRESS_POLL.min(remaining)).await;
    }
}

/// Runs a [`restart_schedule`] over `nodes`, one event at a time, each paced
/// by its victim's progress rather than by time: an event drawn with delay
/// `d` restarts its victim once the victim has applied `1 + (d - 50 ms) /
/// 200 ms` heights above the highest it had applied when the event before it
/// ended (when the schedule started, for the first), or after
/// [`MAX_RESTART_WAIT`] when it has not, so a stalled node never hangs the
/// run. The highest counts across restarts, so a restarted victim must apply
/// new heights. Each restart keeps its victim down for the event's downtime
/// and waits for its new start ([`restart_observed_with`]). Every engine must
/// still run when an event crashes its victim ([`check_engines_running`]).
pub(super) async fn paced_restarts<B, M, EC>(
    context: &deterministic::Context,
    cluster: &Cluster<M>,
    nodes: &mut [CorrectEngine<B, M, EC>],
    observations: &[EngineObservations],
    events: Vec<RestartEvent>,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    for event in events {
        let target = observations[event.victim].max_applied() + paced_heights(event.delay);
        wait_for_progress(context, MAX_RESTART_WAIT, || {
            observations[event.victim].max_applied() >= target
        })
        .await;
        check_engines_running(nodes, None);
        restart_observed_with(context, cluster, &mut nodes[event.victim], event.downtime).await;
    }
}

/// Restarts `node`, waiting `down` between abort and rejoin, and waits until
/// its new start is recorded, or [`MAX_RESTART_WAIT`] when it is not, so the
/// checks of that start see every restart, even one that comes when the run
/// has met its goal.
pub(super) async fn restart_observed_with<B, M, EC>(
    context: &deterministic::Context,
    cluster: &Cluster<M>,
    node: &mut CorrectEngine<B, M, EC>,
    down: Duration,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    let starts = node.observations.starts();
    node.restart(context, cluster, down).await;
    wait_for_progress(context, MAX_RESTART_WAIT, || {
        node.observations.starts() > starts
    })
    .await;
}

/// The message of the panic `run` must raise, without the preamble of a
/// failed `assert_eq!`.
#[cfg(test)]
pub(super) fn failure<T>(run: impl FnOnce() -> T) -> String {
    let payload = panic::catch_unwind(panic::AssertUnwindSafe(run))
        .err()
        .expect("the run must fail");
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .expect("a panic must carry a string message");
    message
        .strip_prefix("assertion `left == right` failed: ")
        .unwrap_or(message)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::Handoff;
    use commonware_runtime::Runner as _;

    #[test]
    fn failure_reads_literal_and_formatted_panics() {
        assert_eq!(failure(|| panic!("literal failure")), "literal failure");
        let detail = "formatted failure";
        assert_eq!(failure(|| panic!("{detail}")), detail);
        assert!(failure(|| assert_eq!(1, 2, "control failed")).starts_with("control failed"));
    }

    /// Every downtime of the table is drawn by one byte value in eight, and
    /// the table ascends to [`MAX_RESTART_DOWNTIME`], the downtime the bounds
    /// of the restart phase charge every restart.
    #[test]
    fn every_downtime_is_drawn_equally_often() {
        let mut drawn = std::collections::BTreeMap::new();
        for byte in 0..=u8::MAX {
            *drawn.entry(draw_downtime(byte)).or_insert(0usize) += 1;
        }
        assert_eq!(drawn.len(), RESTART_DOWNTIMES.len());
        assert!(
            drawn
                .values()
                .all(|&count| count == 256 / RESTART_DOWNTIMES.len()),
            "{drawn:?}"
        );
        assert!(RESTART_DOWNTIMES.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(RESTART_DOWNTIMES.last(), Some(&MAX_RESTART_DOWNTIME));
    }

    /// A schedule reads three bytes of its stream per event: its delay, its
    /// victim and its downtime, in that order.
    #[test]
    fn a_schedule_draws_three_bytes_per_event() {
        let tape: Vec<u8> = (0..32).collect();
        let events = restart_schedule(&mut FuzzRng::new(tape.clone()), 64, 4);
        let mut stream = FuzzRng::new(tape);
        for event in &events {
            let mut sample = [0u8; 3];
            stream.fill(&mut sample[..]);
            assert_eq!(
                event.delay,
                Duration::from_millis(50 + u64::from(sample[0] % 16) * 50)
            );
            assert_eq!(event.victim, usize::from(sample[1]) % 4);
            assert_eq!(event.downtime, draw_downtime(sample[2]));
        }
    }

    /// A forced downtime replaces every draw until its guard drops.
    #[test]
    fn a_forced_downtime_lasts_until_its_guard_drops() {
        {
            let _forced = force_downtime(MAX_RESTART_DOWNTIME);
            assert!((0..=u8::MAX).all(|byte| draw_downtime(byte) == MAX_RESTART_DOWNTIME));
        }
        assert_eq!(draw_downtime(0), RESTART_DOWNTIMES[0]);
    }

    /// The liveness check passes an engine whose task runs and fails one
    /// whose task ended with [`ACTOR_LIVENESS`], reading each task with one
    /// poll that never waits.
    #[test]
    fn actor_liveness_fails_an_ended_engine_task() {
        deterministic::Runner::default().start(|context| async move {
            let mut running = context
                .child("running")
                .spawn(|_| std::future::pending::<()>());
            let mut ended = context.child("ended").spawn(|_| async {});
            context.sleep(Duration::from_millis(1)).await;
            assert!(!task_ended(&mut running));
            require_running(0, false, 0);
            assert!(task_ended(&mut ended));
            let message = failure(|| require_running(1, true, 7));
            assert!(message.starts_with(ACTOR_LIVENESS), "{message}");
            assert!(
                message.contains("honest Glue engine 1 exited early"),
                "{message}"
            );
        });
    }

    /// A panic the storage faults' hook recorded as stray while their scope is
    /// in force fails the liveness check first, with its own prefix, even for
    /// an engine whose task ended; without a scope the check fails with
    /// [`ACTOR_LIVENESS`].
    #[test]
    fn actor_liveness_reports_a_stray_storage_panic_first() {
        let controller = Arc::new(storage_io::StorageFaultController::new(
            "engine-0".to_string(),
            &[],
        ));
        let scope = storage_io::scope(controller);
        let planted = panic::catch_unwind(|| panic!("a planted panic outside the victim"));
        assert!(planted.is_err());
        let message = failure(|| require_running(1, true, 7));
        assert!(message.starts_with(STRAY_PANIC), "{message}");
        drop(scope);
        let message = failure(|| require_running(1, true, 7));
        assert!(message.starts_with(ACTOR_LIVENESS), "{message}");
    }

    #[test]
    #[should_panic(expected = "the run must fail")]
    fn failure_rejects_a_successful_run() {
        failure(|| ());
    }

    #[test]
    #[should_panic(expected = "a panic must carry a string message")]
    fn failure_rejects_a_non_string_panic() {
        failure(|| panic::panic_any(7_u8));
    }

    /// A progress wait returns as soon as its condition holds, read every
    /// [`PROGRESS_POLL`], and a stalled one at its fallback, never later.
    #[test]
    fn a_progress_wait_ends_at_progress_or_its_fallback() {
        deterministic::Runner::default().start(|context| async move {
            let begun = context.current();
            assert!(wait_for_progress(&context, MAX_RESTART_WAIT, || true).await);
            assert_eq!(context.current(), begun);

            assert!(!wait_for_progress(&context, MAX_RESTART_WAIT, || false).await);
            let stalled = context.current();
            assert_eq!(stalled.duration_since(begun).unwrap(), MAX_RESTART_WAIT);

            let reached = stalled + Duration::from_millis(255);
            assert!(
                wait_for_progress(&context, MAX_RESTART_WAIT, || context.current() >= reached)
                    .await
            );
            assert_eq!(
                context.current().duration_since(stalled).unwrap(),
                Duration::from_millis(260)
            );
        });
    }

    /// A report whose every count is above zero, with `fold_checks` read-backs.
    fn report(fold_checks: Option<usize>) -> RunReport {
        RunReport {
            target: "test",
            database: "any",
            marshal: "standard",
            pipeline: PipelineConfig {
                handoff: Handoff::Wait,
                optimistic_views: commonware_consensus::types::ViewDelta::zero(),
                branch_key: true,
            },
            outcome: Outcome::Suffix,
            liveness: LivenessOutcome::Skipped(super::super::liveness::LivenessSkip::PruneEnabled),
            counts: Counts {
                correct_nodes: 4,
                chain_heights: 1,
                unlinked_anchors: 0,
                state_comparisons: 1,
                verdict_comparisons: 1,
                retention_checks: 1,
                prunes: 0,
                sync_starts: 0,
                synced_nodes: 0,
                restarts: 0,
                live_restarts: 0,
                fold_checks,
                fold_keys: 2,
                prepared_handoffs: 0,
            },
        }
    }

    /// An unmeasured report names its reason: no read-back when that alone
    /// is missing, nothing compared otherwise.
    #[test]
    fn an_unmeasured_report_names_its_reason() {
        let pipeline = PipelineConfig {
            handoff: Handoff::Wait,
            optimistic_views: commonware_consensus::types::ViewDelta::zero(),
            branch_key: true,
        };
        assert!(report(Some(1)).measured());
        assert!(report(None).measured());
        assert!(
            report(Some(0))
                .to_string()
                .ends_with(" UNMEASURED (nothing was read back)")
        );
        let skipped = LivenessOutcome::Skipped(super::super::liveness::LivenessSkip::SkippedRun);
        let keyed = RunReport::skipped(
            "test",
            "any",
            "standard",
            pipeline,
            true,
            Outcome::NoCase,
            skipped,
        );
        assert_eq!(keyed.counts.fold_checks, Some(0));
        assert!(
            keyed
                .to_string()
                .ends_with(" UNMEASURED (nothing was compared)")
        );
        let plain = RunReport::skipped(
            "test",
            "keyless",
            "standard",
            pipeline,
            false,
            Outcome::NoCase,
            skipped,
        );
        assert_eq!(plain.counts.fold_checks, None);
        assert!(plain.to_string().contains(" fold_checks=- "));
    }
}
