//! Machinery shared by the two drivers: cluster setup, correct-node startup and
//! restart, the measurement point, and the run report.
//!
//! A run ends when every correct node has applied the required number of
//! heights past the last round its driver scripts, or when its bounded timeout
//! expires.
//! Completion is keyed on application rather than on delivery, because the
//! database commitment I2 compares is written only once the batch is applied.
//! Progress is never asserted: a cluster that stalls simply stops at the
//! timeout, and the invariants are then checked over whatever was observed,
//! including nothing.

#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
use super::net_faults;
use super::{
    NAMESPACE, NUM_IDENTITIES, PublicKey, RESTART_DOWNTIME, Scheme,
    app::{Block, CorrectApp},
    backend::Backend,
    invariants::{self, Counts, EngineObservations, RetentionWindow},
    marshal::Marshal,
    stack::{
        ElectorConfig, EngineConfig, MAX_PENDING_ACKS, SYNC_CONFIG, register_channels, spawn_engine,
    },
};
use commonware_consensus::{
    marshal::{ancestry::BlockProvider, core::Mailbox as MarshalMailbox},
    types::View,
};
use commonware_cryptography::Digestible;
use commonware_glue::stateful::{PruneConfig, db::SyncEngineConfig};
use commonware_p2p::simulated::{
    Config as NetworkConfig, Link, Network as SimulatedNetwork, Oracle,
};
use commonware_runtime::{Clock as _, Handle, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{
    FuzzRng, NZUsize, probability,
    sync::{Mutex, Once},
};
use rand::RngExt as _;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    panic,
    sync::Arc,
    time::Duration,
};
#[cfg(feature = "dkg")]
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// Environment variable enabling the per-run report.
const REPORT_ENV: &str = "GLUE_FUZZ_LOG";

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
    /// Why the run stopped.
    pub outcome: Outcome,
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
        keyed: bool,
        outcome: Outcome,
    ) -> Self {
        Self {
            target,
            database,
            marshal,
            outcome,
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
            "[{}] database={} marshal={} outcome={} correct_nodes={} chain_heights={} \
             unlinked_anchors={} state_comparisons={} verdict_comparisons={} retention_checks={} \
             prunes={} sync_starts={} synced_nodes={} restarts={} live_restarts={} fold_checks={} \
             fold_keys={}{}",
            self.target,
            self.database,
            self.marshal,
            self.outcome,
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

/// A panic recorded inside a [`tolerating`] scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Panic {
    /// The engine whose task raised the panic, or `None` if the task belongs
    /// to no engine.
    pub(crate) engine: Option<usize>,
    /// Where the panic was raised and what it said.
    pub(crate) message: String,
}

thread_local! {
    /// The panics raised on this thread while a [`tolerating`] scope is open
    /// on it, or `None` outside one.
    static RECORDED: RefCell<Option<Vec<Panic>>> = const { RefCell::new(None) };

    /// The engine whose task this thread is polling, if the task belongs to
    /// one.
    static RUNNING: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Marks what this thread is running until dropped: a task of one engine, or
/// code that belongs to no engine.
struct Running {
    previous: Option<usize>,
}

impl Running {
    fn enter(engine: Option<usize>) -> Self {
        Self {
            previous: RUNNING.replace(engine),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.set(self.previous);
    }
}

/// A future whose panics are attributed to one engine, or to no engine.
///
/// The attribution covers every poll of the future and its drop, which is
/// where the state of an aborted task is released.
#[cfg(feature = "dkg")]
struct Attributed<Fut> {
    engine: Option<usize>,
    /// Present until the future is dropped.
    future: Option<Pin<Box<Fut>>>,
}

#[cfg(feature = "dkg")]
impl<Fut: Future> Future for Attributed<Fut> {
    type Output = Fut::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _running = Running::enter(this.engine);
        this.future
            .as_mut()
            .expect("the future is present until it is dropped")
            .as_mut()
            .poll(cx)
    }
}

#[cfg(feature = "dkg")]
impl<Fut> Drop for Attributed<Fut> {
    fn drop(&mut self) {
        let _running = Running::enter(self.engine);
        self.future = None;
    }
}

/// The future `start` returns, run so that a panic it raises is attributed
/// to `engine`.
///
/// The attribution covers `start` itself, every poll of the future, and its
/// drop. The deterministic runtime runs every task on the thread that started
/// it, so one thread-local mark names the engine whose task is running.
#[cfg(feature = "dkg")]
pub(crate) fn attributed<Fut: Future>(
    engine: usize,
    start: impl FnOnce() -> Fut,
) -> impl Future<Output = Fut::Output> {
    let future = {
        let _running = Running::enter(Some(engine));
        Box::pin(start())
    };
    Attributed {
        engine: Some(engine),
        future: Some(future),
    }
}

/// Run `run` attributed to no engine, whatever task calls it.
///
/// This is for harness code an engine's task calls into, so that a panic in
/// it is never taken for the engine's.
pub(crate) fn unattributed<T>(run: impl FnOnce() -> T) -> T {
    let _running = Running::enter(None);
    run()
}

/// `future`, run attributed to no engine, whatever task awaits it.
///
/// This is for a future of the harness that an engine's task awaits: where
/// [`unattributed`] covers one call, this covers every poll of the future
/// and its drop.
#[cfg(feature = "dkg")]
pub(crate) fn unattributed_future<Fut: Future>(future: Fut) -> impl Future<Output = Fut::Output> {
    Attributed {
        engine: None,
        future: Some(Box::pin(future)),
    }
}

/// Print the reproducing input before the process aborts.
///
/// The hook is installed ahead of libFuzzer's, which prints and aborts, so
/// anything queued after it would never reach the terminal. Inside a
/// [`tolerating`] scope a panic is only recorded.
fn install_input_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let recorded = RECORDED.with(|recorded| {
                recorded
                    .borrow_mut()
                    .as_mut()
                    .map(|panics| {
                        panics.push(Panic {
                            engine: RUNNING.get(),
                            message: info.to_string(),
                        })
                    })
                    .is_some()
            });
            if recorded {
                return;
            }
            let controls = CONTROLS.lock().clone();
            if !controls.is_empty() {
                eprintln!("Panicked with input: {controls}");
            }
            let tape = IN_FLIGHT.lock().clone();
            if !tape.is_empty() {
                eprintln!("Panicked with raw_bytes: {tape:?}");
            }
            previous(info);
        }));
    });
}

/// Run `run` with every panic raised on this thread recorded instead of
/// reported, and return what it returned, or the payload of the panic that
/// left it, together with the recorded panics.
///
/// This is for a run whose runtime catches the panics of its tasks because
/// some of them are tolerated. Under libFuzzer every panic aborts the process
/// from the panic hook, before the runtime can catch it, so while `run`
/// executes the hook only records. The caller judges what was recorded: the
/// deterministic runtime polls every task on the thread that started it, so
/// the record holds exactly the panics of the run, each with the engine its
/// task was [`attributed`] to.
#[cfg(feature = "dkg")]
pub(crate) fn tolerating<T>(run: impl FnOnce() -> T) -> (std::thread::Result<T>, Vec<Panic>) {
    install_input_panic_hook();
    RECORDED.with(|recorded| *recorded.borrow_mut() = Some(Vec::new()));
    let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
    let recorded = RECORDED
        .with(|recorded| recorded.borrow_mut().take())
        .unwrap_or_default();
    (result, recorded)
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
/// own: `controls` describes the rest of the input and is printed with the
/// tape. An empty description prints nothing.
pub(crate) fn report_input<R: Reportable>(
    controls: &impl fmt::Display,
    raw_bytes: &[u8],
    run: impl FnOnce() -> R,
) {
    install_input_panic_hook();
    *CONTROLS.lock() = controls.to_string();
    IN_FLIGHT.lock().clear();
    IN_FLIGHT.lock().extend_from_slice(raw_bytes);
    let report = run();

    // A run that measured nothing it should have is always reported, so it is
    // never silently counted as a run that found nothing.
    if report.unexpected() || std::env::var_os(REPORT_ENV).is_some() {
        eprintln!("{report}");
    }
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
    let fixture = commonware_consensus::simplex::mocks::scheme::fixture_with::<false, true, true, _>(
        context,
        NAMESPACE,
        NUM_IDENTITIES,
    );
    let participants: Arc<[PublicKey]> = fixture.participants.clone().into();
    let oracle = network(context, &participants).await;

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
    /// Sync engine tuning.
    pub(super) sync: SyncEngineConfig,
    /// Request peer state sync at every start. The startup plan honours the
    /// request only until a sync completes.
    pub(super) state_sync: bool,
    /// The rollback partition of what this node sends, applied at every start,
    /// or none.
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    pub(super) rollback: Option<super::rollback::Filter>,
}

impl<EC> NodeConfig<EC> {
    /// A node that never state syncs, with pruning `prune`.
    pub(super) const fn new(elector: EC, prune: Option<PruneConfig>) -> Self {
        Self {
            elector,
            prune,
            sync: SYNC_CONFIG,
            state_sync: false,
            #[cfg(feature = "stateful-cert-mock-rollback-db")]
            rollback: None,
        }
    }
}

/// One correct identity's engine, retained so a restart can rebuild it on the
/// same storage partitions under the same key.
pub(super) struct CorrectEngine<B: Backend, M: Marshal, EC> {
    pub(super) engine: usize,
    identity: PublicKey,
    scheme: Scheme,
    partition: String,
    config: NodeConfig<EC>,
    pub(super) observations: EngineObservations,
    handle: Handle<()>,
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
            backend: PhantomData,
        }
    }

    /// Crash this engine and bring it back on its retained storage.
    ///
    /// A restart reuses the identity's key, its channel registrations, and its
    /// storage partitions, so the rebuilt engine reconciles its database set
    /// against marshal's processed anchor and comes back with an empty pending
    /// map, forcing lazy recovery on its next proposal or verification.
    pub(super) async fn restart(
        &mut self,
        context: &deterministic::Context,
        cluster: &Cluster<M>,
        downtime: Duration,
    ) {
        // Wait until every task of the old engine is gone, and with it every
        // sync it started, before the same partitions reopen.
        let live = self.observations.live();
        self.handle.abort();
        let _ = (&mut self.handle).await;
        commonware_runtime::Clock::sleep(context, downtime).await;
        self.handle = spawn::<B, M, EC>(
            context,
            cluster,
            self.engine,
            &self.identity,
            &self.scheme,
            &self.partition,
            &self.config,
            &self.observations,
        )
        .await;
        self.observations.note_restart(live);
    }
}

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
) -> Handle<()>
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    let channels = register_channels(&cluster.oracle, identity).await;
    let context = context.child("correct").with_attribute("index", engine);
    let engine_config = EngineConfig {
        identity: identity.clone(),
        scheme: scheme.clone(),
        elector: config.elector.clone(),
        genesis: cluster.genesis.clone(),
        partition_prefix: partition.to_string(),
        application: CorrectApp::<B, M>::new(cluster.genesis.clone(), observations.clone()),
        observations: observations.clone(),
        prune: config.prune,
        sync: config.sync,
        state_sync: config.state_sync,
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
            (MAX_PENDING_ACKS.get() + config.retained_qmdb_blocks) as u64
        }),
        initial_floor: B::prune_floor(&genesis.commitment),
    }
}

/// Draw a restart schedule from the tape.
///
/// The events are executed one at a time by a single task, which is what
/// enforces that at most one correct identity is ever down.
pub(crate) fn restart_schedule(
    rng: &mut FuzzRng,
    count: u8,
    nodes: usize,
) -> Vec<(Duration, usize)> {
    (0..count)
        .map(|_| {
            let mut sample = [0u8; 2];
            rng.fill(&mut sample[..]);
            (
                Duration::from_millis(50 + u64::from(sample[0] % 16) * 50),
                usize::from(sample[1]) % nodes,
            )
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
    nodes
        .iter()
        .map(|node| {
            let mut applied = node.observations.subscribe_applied();
            context
                .child("waiter")
                .with_attribute("index", node.engine)
                .spawn(move |_| async move {
                    let mut heights = BTreeSet::new();
                    while heights.len() < required {
                        match applied.recv().await {
                            Some((height, view)) => {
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

/// Check the invariants over the correct nodes and report what was compared.
pub(super) fn measure<B: Backend, M: Marshal, EC>(
    target: &'static str,
    outcome: Outcome,
    nodes: &[CorrectEngine<B, M, EC>],
    observations: &[EngineObservations],
    genesis: &Block<M>,
    prune: Option<PruneConfig>,
) -> RunReport {
    let correct: Vec<(usize, &EngineObservations)> = nodes
        .iter()
        .map(|node| (node.engine, &node.observations))
        .collect();
    let (retention_checks, prunes) =
        invariants::check_retention(&correct, retention_window::<B, M>(prune, genesis));
    let (sync_starts, synced_nodes) = invariants::check_state_sync(&correct);
    invariants::check_durability_bracket(&correct, MAX_PENDING_ACKS.get());
    let (chain_heights, unlinked_anchors) =
        invariants::check_chain_of_blocks(&correct, genesis.digest());
    let state_comparisons = invariants::check_state_agreement(&correct);
    let verdict_comparisons = invariants::check_verdict_agreement(&correct);
    // I14 comes after I1-I3, so a state every correct node holds identically
    // wrong is told apart from one they disagree on.
    let (fold_checks, fold_keys) = invariants::check_state_fold(&correct);
    let counts = Counts {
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
    };
    RunReport {
        target,
        database: B::NAME,
        marshal: M::NAME,
        outcome,
        counts,
    }
}

/// The downtime a scheduled restart waits between abort and rejoin.
pub(super) const fn downtime() -> Duration {
    RESTART_DOWNTIME
}

/// The longest a scheduled restart waits for its victim's progress: long
/// enough for a node that has just started, or has just restarted, to apply
/// its next height, and well inside the 30 s run timeout.
pub(super) const MAX_RESTART_WAIT: Duration = Duration::from_secs(3);

/// Milliseconds of a drawn restart delay per height the victim applies
/// before the restart: a delay of 50 ms to 800 ms waits for one to four new
/// heights.
const DELAY_MS_PER_HEIGHT: u64 = 200;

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
/// new heights. Each restart waits for its new start ([`restart_observed`]).
pub(super) async fn paced_restarts<B, M, EC>(
    context: &deterministic::Context,
    cluster: &Cluster<M>,
    nodes: &mut [CorrectEngine<B, M, EC>],
    observations: &[EngineObservations],
    events: Vec<(Duration, usize)>,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    for (delay, victim) in events {
        let heights = 1 + (delay.as_millis() as u64).saturating_sub(50) / DELAY_MS_PER_HEIGHT;
        let target = observations[victim].max_applied() + heights;
        wait_for_progress(context, MAX_RESTART_WAIT, || {
            observations[victim].max_applied() >= target
        })
        .await;
        restart_observed(context, cluster, &mut nodes[victim]).await;
    }
}

/// Restarts `node` and waits until its new start is recorded, or
/// [`MAX_RESTART_WAIT`] when it is not, so the checks of that start see every
/// restart, even one that comes when the run has met its goal.
pub(super) async fn restart_observed<B, M, EC>(
    context: &deterministic::Context,
    cluster: &Cluster<M>,
    node: &mut CorrectEngine<B, M, EC>,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    EC: ElectorConfig,
{
    let starts = node.observations.starts();
    node.restart(context, cluster, downtime()).await;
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
        .expect("an invariant fails with a formatted message");
    message
        .strip_prefix("assertion `left == right` failed: ")
        .unwrap_or(message)
        .to_string()
}

/// Pinned measurements of fixed inputs, so a change that must leave every run
/// as it was can show that it did.
#[cfg(test)]
pub(super) mod pins {
    use super::RunReport;

    /// What a cluster run measured, in the report's order, without the counts
    /// of the applied-state read-back: reading the state back must leave every
    /// other count as it was.
    pub(in super::super) fn cluster(report: &RunReport) -> String {
        let counts = &report.counts;
        format!(
            "{} {} {} {} {} {} {} {} {} {} {}",
            report.outcome,
            counts.correct_nodes,
            counts.chain_heights,
            counts.unlinked_anchors,
            counts.state_comparisons,
            counts.verdict_comparisons,
            counts.retention_checks,
            counts.prunes,
            counts.sync_starts,
            counts.synced_nodes,
            counts.restarts,
        )
    }

    /// Asserts that every measured line equals its pin, naming each that does
    /// not and printing every measured line in the form a pin takes.
    pub(in super::super) fn assert_pinned(measured: &[String], pinned: &[&str]) {
        let changed: Vec<String> = measured
            .iter()
            .zip(pinned)
            .enumerate()
            .filter(|(_, (measured, pinned))| measured != *pinned)
            .map(|(index, (measured, pinned))| {
                format!("#{index}: pinned {pinned:?}, measured {measured:?}")
            })
            .collect();
        assert!(
            changed.is_empty() && measured.len() == pinned.len(),
            "{} of {} pinned reports changed, {} measured:\n{}\nmeasured:\n{}",
            changed.len(),
            pinned.len(),
            measured.len(),
            changed.join("\n"),
            measured
                .iter()
                .map(|line| format!("{line:?},"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::Runner as _;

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
            outcome: Outcome::Suffix,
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
            },
        }
    }

    /// An unmeasured report names its reason: no read-back when that alone
    /// is missing, nothing compared otherwise.
    #[test]
    fn an_unmeasured_report_names_its_reason() {
        assert!(report(Some(1)).measured());
        assert!(report(None).measured());
        assert!(
            report(Some(0))
                .to_string()
                .ends_with(" UNMEASURED (nothing was read back)")
        );
        let keyed = RunReport::skipped("test", "any", "standard", true, Outcome::NoCase);
        assert_eq!(keyed.counts.fold_checks, Some(0));
        assert!(
            keyed
                .to_string()
                .ends_with(" UNMEASURED (nothing was compared)")
        );
        let plain = RunReport::skipped("test", "keyless", "standard", false, Outcome::NoCase);
        assert_eq!(plain.counts.fold_checks, None);
        assert!(plain.to_string().contains(" fold_checks=- "));
    }
}
