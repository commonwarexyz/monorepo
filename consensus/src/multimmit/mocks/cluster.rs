//! A reusable deterministic Multimmit cluster over the simulated network.
//!
//! The harness launches complete production engines (ingress, verifier, voter, resolver, storage)
//! for one committee, with per-node crash/restart, link partitions, and finality assertions. It
//! runs only under the deterministic runtime, so wall-clock schedules replay exactly per seed.

#[cfg(test)]
use crate::multimmit::storage::partitions;
use crate::{
    Reporter, Viewable as _,
    multimmit::{
        actors::{resolver, voter},
        config::{LeaderSchedule, Tuning},
        engine::{Config as EngineConfig, Engine, Overrides, Planes, Running},
        epoch::Sealed,
        machine::{Generation, Inspection},
        mocks::{Committee, Fixture, MockApplication},
        types::{Activity, CertificateId, PathLimits, ViewProof, genesis_history},
    },
    types::{Participant, View, ViewDelta},
};
use commonware_actor::Feedback;
use commonware_cryptography::{
    Sha256, Signer as _, ed25519, ed25519::PrivateKey as Ed25519PrivateKey,
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::simulated::{
    Config as NetworkConfig, Control, Link, Network, Oracle, Receiver as SimulatedReceiver,
    Sender as SimulatedSender,
};
#[cfg(test)]
use commonware_p2p::{LimitedSender, Recipients};
use commonware_parallel::Sequential;
#[cfg(test)]
use commonware_runtime::Storage as _;
#[cfg(test)]
use commonware_runtime::telemetry::metrics::count_running_tasks;
use commonware_runtime::{
    Clock as _, Handle, Quota, Spawner, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic,
    mocks::{DelayedSyncContext, PendingSyncs, release_pending_syncs},
};
use commonware_utils::{NZU32, NZUsize, probability, sync::Mutex};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::{self, Future},
    num::{NonZeroU32, NonZeroUsize},
    sync::{Arc, LazyLock},
    time::Duration,
};
#[cfg(test)]
use std::{num::NonZeroU64, time::SystemTime};

/// Mixed into the cluster seed for extra identities.
///
/// Committee keys derive from `seed ^ (index + 1)`, so the mask keeps extra identities apart from
/// them.
const EXTRA_IDENTITY_SEED_MASK: u64 = 0xdead_beef;

/// How often the wait helpers poll production and finality progress.
const PROGRESS_POLL: Duration = Duration::from_millis(100);

/// How often [`Cluster::wait_view`] polls view progress.
const VIEW_POLL: Duration = Duration::from_millis(10);

/// How long a cluster's applications look for the L-QC a payment references.
#[cfg(any(test, feature = "fuzz"))]
const REFERENCE_TIMEOUT: Duration = Duration::from_secs(1);

/// Returns the page cache for cluster journals, so opening and sealing one share a logical page
/// size.
pub(crate) fn page_cache() -> CacheRef {
    CacheRef::new(paged::page_size(4_096), NZUsize!(8))
}

/// Simulated-network channel of the transaction-block data plane.
pub const DATA_CHANNEL: u64 = 0;

/// Simulated-network channel of the vote and proposal plane.
pub const CONSENSUS_CHANNEL: u64 = 1;

/// Simulated-network channel of the certificate plane.
pub const CERTIFICATE_CHANNEL: u64 = 2;

/// Simulated-network channel of the view-proof resolver plane.
pub const RESOLVER_CHANNEL: u64 = 3;

type MockEngineConfig<S> = EngineConfig<
    Sha256,
    S,
    MockApplication,
    MockApplication,
    ClusterReporter<S>,
    Sequential,
    Sequential,
    ClusterBlocker,
>;

type ActivityCallback<S> = Box<dyn FnMut(Activity<S, Sha256Digest>) -> Feedback + Send + 'static>;
type BlockCallback = Box<dyn FnMut(ed25519::PublicKey, ed25519::PublicKey) + Send + 'static>;

#[derive(Clone)]
struct ClusterBlocker {
    inner: Control<ed25519::PublicKey, deterministic::Context>,
    me: ed25519::PublicKey,
    callback: Option<Arc<Mutex<BlockCallback>>>,
}

impl commonware_p2p::Blocker for ClusterBlocker {
    type Name = ed25519::PublicKey;

    #[allow(
        clippy::disallowed_methods,
        reason = "the test wrapper must preserve the inner blocker's feedback"
    )]
    fn block(&mut self, peer: Self::Name) -> Feedback {
        if let Some(callback) = &self.callback {
            callback.lock()(self.me.clone(), peer.clone());
        }
        commonware_p2p::Blocker::block(&mut self.inner, peer)
    }

    fn blocked(&mut self) -> commonware_p2p::BlockedSubscription<Self::Name> {
        commonware_p2p::Blocker::blocked(&mut self.inner)
    }
}

/// What one slot's engines reported for Marshal to store, across restarts.
#[derive(Default)]
struct Stored {
    /// The view and history commitment of the newest verified L-QC.
    proven: Option<(View, Sha256Digest)>,
    /// The parent of every reported history record, by commitment.
    records: BTreeMap<Sha256Digest, Sha256Digest>,
}

/// Records what one engine reports for Marshal and forwards its activity to a test callback until
/// the engine crashes.
///
/// Every clone shares one callback slot, so detaching through the cluster's clone silences the
/// clones the engine's tasks hold.
#[derive(Clone)]
struct ClusterReporter<S: Fixture> {
    callback: Arc<Mutex<Option<ActivityCallback<S>>>>,
    stored: Arc<Mutex<Stored>>,
    /// The identifiers of the L-QCs Marshals can serve, unless this engine has no Marshal.
    served: Option<Arc<Mutex<BTreeSet<CertificateId<Sha256Digest>>>>>,
}

impl<S: Fixture> ClusterReporter<S> {
    fn attached(callback: ActivityCallback<S>) -> Self {
        Self {
            callback: Arc::new(Mutex::new(Some(callback))),
            stored: Arc::default(),
            served: None,
        }
    }

    /// Drops the callback, so later engine reports are neither recorded nor reach the test.
    fn detach(&self) {
        self.callback.lock().take();
    }
}

impl<S: Fixture> Default for ClusterReporter<S> {
    fn default() -> Self {
        Self::attached(Box::new(|_| Feedback::Ok))
    }
}

impl<S: Fixture> Reporter for ClusterReporter<S> {
    type Activity = Activity<S, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let mut callback = self.callback.lock();
        let Some(callback) = callback.as_mut() else {
            return Feedback::Ok;
        };
        match &activity {
            Activity::Proven { proof, .. } => {
                let leader = proof.lqc().leader();
                let proven = Some((leader.view(), leader.history()));
                let mut stored = self.stored.lock();
                stored.proven = stored.proven.max(proven);
                if let Some(served) = &self.served {
                    served.lock().insert(proof.id());
                }
            }
            Activity::HistoryAccepted {
                commitment, record, ..
            } => {
                self.stored
                    .lock()
                    .records
                    .insert(*commitment, record.parent());
            }
            _ => {}
        }
        callback(activity)
    }
}

/// Immutable cluster parameters.
#[derive(Clone, Debug)]
pub struct ClusterOptions {
    /// Committee size.
    pub n: u32,
    /// Seed for the deterministic keys and epoch.
    pub seed: u64,
    /// Extra non-committee network identities.
    pub extras: u32,
    /// Explicit leader schedule, or round-robin when absent.
    pub leaders: Option<LeaderSchedule>,
    /// Per-peer, per-plane message rate.
    ///
    /// A deployment rate-limits every plane. Multimmit exits a view as soon as its V-QC forms, so
    /// the network sets its message rate. A quota sized for one view per second starves view exits
    /// while the producer chains keep running.
    pub quota: Quota,
    /// One-way link latency.
    pub latency: Duration,
    /// Uniform per-message link jitter.
    ///
    /// Jitter desynchronizes the replicas' view and ordering schedules. That surfaces
    /// interleavings a uniform-latency cluster can never produce.
    pub jitter: Duration,
    /// Retry interval for a producer that declined to build.
    pub production: Duration,
    /// Retained views below the current one.
    pub view_retention: ViewDelta,
    /// Proposal pipeline depth and vote extension bound of every chain.
    pub limits: PathLimits,
    /// Each chain's own path limits, in chain order, replacing [`Self::limits`].
    pub chain_limits: Option<Vec<PathLimits>>,
    /// Whether chains with `d = 0` and `e = 0` are payment chains.
    pub payments: bool,
    /// Minimum time each engine waits after entering a view it leads before proposing.
    pub min_view_duration: Option<Duration>,
    /// Each engine's [`EngineConfig::mailbox_size`].
    pub mailbox_size: NonZeroUsize,
}

impl Default for ClusterOptions {
    /// A six-node committee over effectively unlimited, low-latency, lossless links.
    fn default() -> Self {
        Self {
            n: 6,
            seed: 0,
            extras: 0,
            leaders: None,
            quota: QUOTA,
            latency: DEFAULT_LATENCY,
            jitter: Duration::ZERO,
            production: Duration::from_millis(100),
            // Deterministic scenarios run hundreds of views, so keep the retained window small
            // enough that retirement is exercised without holding every view.
            view_retention: ViewDelta::new(16),
            limits: PathLimits::new(2, 1),
            chain_limits: None,
            payments: false,
            min_view_duration: None,
            mailbox_size: NonZeroUsize::new(128).unwrap(),
        }
    }
}

impl ClusterOptions {
    /// Creates a cluster configuration with the supplied key seed and committee size.
    pub fn new(seed: u64, n: u32) -> Self {
        Self {
            n,
            seed,
            ..Self::default()
        }
    }

    /// Returns a link with this cluster's latency and jitter that delivers with `success_rate`.
    fn link(&self, success_rate: f64) -> Link {
        Link {
            latency: self.latency,
            jitter: self.jitter,
            success_rate: success_rate
                .try_into()
                .expect("delivery probability must be valid"),
        }
    }
}

/// One network plane whose sends a test can block per recipient.
#[derive(Clone, Copy, Debug)]
pub enum Plane {
    /// The transaction-block data plane.
    Data,
    /// The vote and proposal plane.
    Consensus,
    /// The certificate plane.
    Certificates,
    /// The view-proof and DA-certificate resolver plane.
    Resolver,
}

/// Per-node state that tests inspect or steer.
#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    /// Task label prefix of the running engine.
    task_prefix: Option<String>,
    /// Blocked recipients per [`Plane`].
    blocked: [Arc<Mutex<Vec<ed25519::PublicKey>>>; 4],
}

/// One engine slot: its application, running engine, and observed finality.
struct Node<S: Fixture> {
    app: MockApplication,
    engine: Option<RunningEngine<S>>,
    finality: FinalityHistory,
    stored: Arc<Mutex<Stored>>,
    generation: usize,
    #[cfg(test)]
    hooks: TestHooks,
}

impl<S: Fixture> Node<S> {
    #[allow(
        clippy::missing_const_for_fn,
        reason = "test builds initialize hooks, which is not const"
    )]
    fn new(app: MockApplication) -> Self {
        Self {
            app,
            engine: None,
            finality: FinalityHistory::new(),
            stored: Arc::default(),
            generation: 0,
            #[cfg(test)]
            hooks: TestHooks::default(),
        }
    }
}

/// Launch settings for one engine: its slot, the participant whose keys it signs with, and where
/// its activity goes.
pub struct LaunchSpec<S: Fixture> {
    slot: usize,
    signer: usize,
    label: Option<&'static str>,
    reporter: ClusterReporter<S>,
    transfer: Option<Sealed<Sha256Digest>>,
}

impl<S: Fixture> LaunchSpec<S> {
    /// Launches `slot` with its own participant's keys, labelled by slot and generation, with
    /// activity discarded.
    pub fn new(slot: usize) -> Self {
        Self {
            slot,
            signer: slot,
            label: None,
            reporter: ClusterReporter::default(),
            transfer: None,
        }
    }

    /// Imports this identity's sealed ordinary choices after adoption.
    pub fn transfer(mut self, transfer: Sealed<Sha256Digest>) -> Self {
        self.transfer = Some(transfer);
        self
    }

    /// Signs with `signer`'s key material. A twin half sets this to another participant.
    pub const fn signer(mut self, signer: usize) -> Self {
        self.signer = signer;
        self
    }

    /// Labels the engine's metrics and traces with `label`.
    pub const fn label(mut self, label: &'static str) -> Self {
        self.label = Some(label);
        self
    }

    /// Sends the engine's best-effort activity to `reporter`.
    pub fn reporter<Sn>(mut self, mut reporter: Sn) -> Self
    where
        Sn: Reporter<Activity = Activity<S, Sha256Digest>>,
    {
        self.reporter =
            ClusterReporter::attached(Box::new(move |activity| reporter.report(activity)));
        self
    }
}

/// How [`Cluster::launch_racing`] ended.
#[derive(Debug)]
pub enum Launch<T> {
    /// The engine opened and started.
    Started,
    /// The interrupt resolved first. The open was abandoned and nothing started.
    Interrupted(T),
}

/// The sender a cluster registers for one of its own planes. Tests can block its recipients.
#[cfg(test)]
type OwnSender = BlockingSender<SimulatedSender<ed25519::PublicKey, deterministic::Context>>;
#[cfg(not(test))]
type OwnSender = SimulatedSender<ed25519::PublicKey, deterministic::Context>;

/// The planes a cluster registers for an engine it launches over its own identity.
type OwnPlanes = Planes<OwnSender, SimulatedReceiver<ed25519::PublicKey>>;

/// One deterministic cluster of complete Multimmit engines.
pub struct Cluster<S: Fixture> {
    options: ClusterOptions,
    committee: Committee<S>,
    context: deterministic::Context,
    oracle: Oracle<ed25519::PublicKey, deterministic::Context>,
    identities: Vec<ed25519::PublicKey>,
    nodes: Vec<Node<S>>,
    /// Every L-QC an engine reported while its epoch's Marshal existed.
    served: Arc<Mutex<BTreeSet<CertificateId<Sha256Digest>>>>,
    block_callback: Option<Arc<Mutex<BlockCallback>>>,
    overrides: Overrides,
    #[cfg(test)]
    proposal_policy: crate::multimmit::config::ProposalPolicy,
    production_policy: ProductionPolicy,
    storage_sync_interval: Option<Duration>,
}

struct RunningEngine<S: Fixture> {
    engine: Running<Sha256Digest>,
    proofs: resolver::Server<S, Sha256Digest>,
    flusher: voter::Flusher,
    reporter: ClusterReporter<S>,
    storage_sync_task: Option<Handle<()>>,
}

impl<S: Fixture> RunningEngine<S> {
    /// Stops the engine as of this call.
    ///
    /// Aborting the root task cancels the engine's other tasks only once the runtime polls the
    /// root again, so they may still run before then. Detaching the reporter first keeps that
    /// tail out of the activity a test observes.
    fn abort(&self) {
        self.reporter.detach();
        self.engine.abort();
        if let Some(task) = &self.storage_sync_task {
            task.abort();
        }
    }

    async fn join(self) {
        // The engine was aborted first, so its root task reports the abort.
        let _ = self.engine.join().await;
        if let Some(task) = self.storage_sync_task {
            task.abort();
            let _ = task.await;
        }
    }
}

#[cfg(test)]
#[derive(Clone)]
struct BlockingSender<Sn> {
    inner: Sn,
    me: ed25519::PublicKey,
    identities: Vec<ed25519::PublicKey>,
    blocked: Arc<Mutex<Vec<ed25519::PublicKey>>>,
}

#[cfg(test)]
impl<Sn> LimitedSender for BlockingSender<Sn>
where
    Sn: LimitedSender<Name = ed25519::PublicKey>,
{
    type Name = ed25519::PublicKey;
    type Checked<'a>
        = Sn::Checked<'a>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let blocked = self.blocked.lock().clone();
        if blocked.is_empty() {
            return self.inner.check(recipients);
        }

        let allowed = |peer: &ed25519::PublicKey| !blocked.contains(peer);
        let recipients = match recipients {
            Recipients::All | Recipients::AllBut(_) => Recipients::Some(
                self.identities
                    .iter()
                    .filter(|&peer| {
                        peer != &self.me
                            && allowed(peer)
                            && !matches!(&recipients, Recipients::AllBut(key) if peer == key)
                    })
                    .cloned()
                    .collect(),
            ),
            Recipients::Some(peers) => {
                Recipients::Some(peers.into_iter().filter(allowed).collect())
            }
            Recipients::One(peer) if allowed(&peer) => Recipients::One(peer),
            Recipients::One(_) => Recipients::Some(Vec::new()),
        };
        self.inner.check(recipients)
    }
}

#[derive(Clone)]
struct FinalityHistory {
    generation: Generation,
    finality_floor: View,
}

impl FinalityHistory {
    const fn new() -> Self {
        Self {
            generation: Generation::new(0),
            finality_floor: View::zero(),
        }
    }

    fn observe(&mut self, node: usize, inspection: &Inspection<Sha256Digest>) {
        // Inspection includes staged journal events. An unclean restart may discard that
        // unsynced suffix, but progress remains monotonic within each process generation.
        let restarted = inspection.generation() > self.generation;
        assert!(
            inspection.generation() >= self.generation,
            "engine {node} generation must not regress"
        );
        assert!(
            restarted || inspection.finality_floor() >= self.finality_floor,
            "engine {node} finality floor must not regress from {} to {}",
            self.finality_floor,
            inspection.finality_floor(),
        );
        self.generation = inspection.generation();
        self.finality_floor = inspection.finality_floor();
    }
}

#[derive(Clone, Copy)]
enum ProductionPolicy {
    Paused,
    Continuous,
    Once,
    Every { interval: usize, polls: usize },
}

impl<S: Fixture> Cluster<S> {
    /// Builds the committee, simulated network, and fully connected links.
    pub async fn new(context: &deterministic::Context, options: ClusterOptions) -> Self {
        let producers = (0..options.n).map(Participant::new).collect();
        Self::new_with_producers(context, options, producers).await
    }

    /// Builds a cluster whose producer chains belong to `producers` in chain order.
    pub async fn new_with_producers(
        context: &deterministic::Context,
        options: ClusterOptions,
        producers: Vec<Participant>,
    ) -> Self {
        let committee = Self::committee(&options, &producers);
        Self::from_committee(context, options, committee).await
    }

    /// Runs a prepared committee, including its exact epoch initialization.
    pub async fn from_committee(
        context: &deterministic::Context,
        options: ClusterOptions,
        committee: Committee<S>,
    ) -> Self {
        assert_eq!(committee.identities.len(), options.n as usize);
        let mut identities = committee.identities.clone();
        for extra in 0..options.extras {
            identities.push(
                Ed25519PrivateKey::from_seed(
                    options.seed ^ EXTRA_IDENTITY_SEED_MASK ^ u64::from(extra),
                )
                .public_key(),
            );
        }
        let oracle = start_network(context, identities.clone(), 4 * 1024 * 1024).await;

        let mut cluster = Self::on_network(context, options, committee, oracle, identities);
        cluster.heal().await;
        cluster
    }

    /// Attaches a committee to an existing network.
    ///
    /// Slots after the committee can follow as verifier-only observers.
    pub(crate) fn on_network(
        context: &deterministic::Context,
        options: ClusterOptions,
        committee: Committee<S>,
        oracle: Oracle<ed25519::PublicKey, deterministic::Context>,
        identities: Vec<ed25519::PublicKey>,
    ) -> Self {
        assert!(identities.starts_with(&committee.identities));
        Self {
            options,
            committee,
            context: context.child("cluster"),
            oracle,
            identities,
            nodes: Vec::new(),
            served: Arc::default(),
            block_callback: None,
            overrides: Overrides::default(),
            #[cfg(test)]
            proposal_policy: Tuning::default().proposal_policy,
            production_policy: ProductionPolicy::Paused,
            storage_sync_interval: None,
        }
    }

    fn committee(options: &ClusterOptions, producers: &[Participant]) -> Committee<S> {
        let mut committee = Committee::builder(options.seed, options.n)
            .producers(producers.to_vec())
            .limits(options.limits);
        committee = committee.payments(options.payments);
        if let Some(limits) = &options.chain_limits {
            committee = committee.chain_limits(limits.clone());
        }
        if let Some(leaders) = &options.leaders {
            committee = committee.leaders(leaders.clone());
        }
        committee.build()
    }

    /// Returns every identity in committee order, followed by any extras.
    pub fn identities(&self) -> Vec<ed25519::PublicKey> {
        self.identities.clone()
    }

    /// Returns whether any engine has started.
    fn started(&self) -> bool {
        self.nodes.iter().any(|node| node.generation > 0)
    }

    /// Installs an observer invoked synchronously when an engine blocks a peer.
    #[cfg(any(test, feature = "mocks"))]
    pub fn set_block_callback(
        &mut self,
        callback: impl FnMut(ed25519::PublicKey, ed25519::PublicKey) + Send + 'static,
    ) {
        assert!(
            !self.started(),
            "the block observer must be installed before any engine starts"
        );
        self.block_callback = Some(Arc::new(Mutex::new(Box::new(callback))));
    }

    /// Selects the proposal policy on every replica before startup.
    #[cfg(test)]
    pub(crate) fn set_proposal_policy(&mut self, policy: crate::multimmit::config::ProposalPolicy) {
        assert!(!self.started());
        self.proposal_policy = policy;
    }

    /// Overrides the journal capacity while no engine runs, so deterministic crash-cut tests can
    /// exercise real capacity demand.
    pub(crate) fn set_journal_capacity(&mut self, capacity: NonZeroUsize) {
        assert!(self.nodes.iter().all(|node| node.engine.is_none()));
        self.overrides.journal_capacity = Some(capacity);
    }

    /// Sets the shared checkpoint cadence before any engine starts.
    #[cfg(test)]
    pub fn set_checkpoint_interval(&mut self, checkpoint_interval: NonZeroU64) {
        assert!(
            !self.started(),
            "checkpoint interval must be set before any engine starts"
        );
        self.overrides.checkpoint_interval = checkpoint_interval;
    }

    /// Delays started durability syncs by releasing them at a fixed interval.
    pub fn set_storage_sync_interval(&mut self, interval: Duration) {
        assert!(
            !interval.is_zero(),
            "storage sync interval must be non-zero"
        );
        assert!(
            !self.started(),
            "storage sync interval must be set before any engine starts"
        );
        self.storage_sync_interval = Some(interval);
    }

    /// Starts one committee engine without waiting for readiness.
    pub async fn start_one(&mut self, index: usize) {
        self.launch(LaunchSpec::new(index)).await;
    }

    /// Adds default slots until `index` exists.
    fn ensure_slot(&mut self, index: usize) {
        while self.nodes.len() <= index {
            self.reserve_slot("");
        }
    }

    /// Waits for every listed engine to become ready.
    pub async fn await_ready(&mut self, nodes: &[usize]) {
        for &index in nodes {
            let ready = self.nodes[index]
                .engine
                .as_mut()
                .expect("engine must be launched")
                .engine
                .ready()
                .await;
            assert!(ready.is_ok(), "engine {index} must become ready");
        }
    }

    /// Returns every committee slot, in participant order.
    pub fn all_nodes(&self) -> Vec<usize> {
        (0..self.options.n as usize).collect()
    }

    /// Returns every producer chain, in chain order.
    pub fn all_chains(&self) -> Vec<u32> {
        let chains = u32::try_from(self.committee.config.producers().len())
            .expect("chain count must fit in u32");
        (0..chains).collect()
    }

    /// Returns the identity at `index`, where committee identities precede extras.
    pub fn identity(&self, index: usize) -> ed25519::PublicKey {
        self.identities[index].clone()
    }

    /// Uses `committee` for later launches.
    ///
    /// Running validators keep their own held sets and private signing journals.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn use_committee(&mut self, committee: Committee<S>) {
        assert_eq!(committee.identities, self.committee.identities);
        self.committee = committee;
    }

    /// Returns the deterministic committee fixture for artifact crafting.
    pub fn fixture(&self) -> Committee<S> {
        self.committee.clone()
    }

    /// Returns one node's shared application handle.
    pub fn app(&self, index: usize) -> &MockApplication {
        &self.nodes[index].app
    }

    /// Returns the simulated-network oracle for custom link and bandwidth schedules.
    pub const fn oracle(&self) -> &Oracle<ed25519::PublicKey, deterministic::Context> {
        &self.oracle
    }

    /// Registers a raw plane endpoint for `index`.
    ///
    /// Tests use this to inject crafted traffic, and Twins campaigns use it to obtain the
    /// participant's single endpoint before splitting it between two halves.
    pub async fn tap(
        &self,
        index: usize,
        channel: u64,
    ) -> (
        SimulatedSender<ed25519::PublicKey, deterministic::Context>,
        SimulatedReceiver<ed25519::PublicKey>,
    ) {
        self.oracle
            .control(self.identities[index].clone())
            .register(channel, self.options.quota)
            .await
            .unwrap()
    }

    /// Returns the tuning every engine in this cluster runs with.
    pub const fn tuning(&self) -> Tuning {
        Tuning {
            production_interval: self.options.production,
            view_retention: self.options.view_retention,
            min_view_duration: self.options.min_view_duration,
            #[cfg(test)]
            proposal_policy: self.proposal_policy,
            ..Tuning::new(Duration::from_millis(500))
        }
    }

    /// Starts every committee engine fresh.
    pub async fn start_all(&mut self) {
        let nodes = (0..self.options.n as usize).collect::<Vec<_>>();
        for &index in &nodes {
            self.start_one(index).await;
        }
        self.await_ready(&nodes).await;
    }

    /// Launches or relaunches the engine in `spec`'s slot over that slot's own four planes.
    ///
    /// Re-registration replaces the previous instance's mailboxes, so a restarted node keeps
    /// receiving on the same four planes its peers already target.
    pub async fn launch(&mut self, spec: LaunchSpec<S>) {
        let launch = self.launch_racing(spec, future::pending::<()>()).await;
        assert!(matches!(launch, Launch::Started));
    }

    /// Launches like [`Self::launch`], unless `interrupt` resolves while the engine is still
    /// opening. In that case the open is dropped mid-recovery and nothing starts.
    pub async fn launch_racing<T>(
        &mut self,
        spec: LaunchSpec<S>,
        interrupt: impl Future<Output = T>,
    ) -> Launch<T> {
        self.ensure_slot(spec.slot);
        let planes = self.own_planes(spec.slot).await;
        self.launch_over_racing(spec, planes, interrupt).await
    }

    /// Registers `slot`'s four planes, wrapping the sends tests can block.
    async fn own_planes(&self, slot: usize) -> OwnPlanes {
        let control = self.oracle.control(self.identities[slot].clone());
        let quota = self.options.quota;
        let (data, data_receiver) = control.register(DATA_CHANNEL, quota).await.unwrap();
        let (consensus, consensus_receiver) =
            control.register(CONSENSUS_CHANNEL, quota).await.unwrap();
        let (certificates, certificates_receiver) =
            control.register(CERTIFICATE_CHANNEL, quota).await.unwrap();
        let (resolver, resolver_receiver) =
            control.register(RESOLVER_CHANNEL, quota).await.unwrap();
        Planes {
            data: (
                self.own_sender(slot, data, Some(Plane::Data)),
                data_receiver,
            ),
            consensus: (
                self.own_sender(slot, consensus, Some(Plane::Consensus)),
                consensus_receiver,
            ),
            certificates: (
                self.own_sender(slot, certificates, Some(Plane::Certificates)),
                certificates_receiver,
            ),
            resolver: (
                self.own_sender(slot, resolver, Some(Plane::Resolver)),
                resolver_receiver,
            ),
        }
    }

    /// Wraps one of `slot`'s plane senders so tests can block its recipients on `plane`.
    #[cfg(test)]
    fn own_sender(
        &self,
        slot: usize,
        sender: SimulatedSender<ed25519::PublicKey, deterministic::Context>,
        plane: Option<Plane>,
    ) -> OwnSender {
        BlockingSender {
            inner: sender,
            me: self.identities[slot].clone(),
            identities: self.identities.clone(),
            blocked: plane.map_or_else(Arc::default, |plane| {
                Arc::clone(&self.nodes[slot].hooks.blocked[plane as usize])
            }),
        }
    }

    #[cfg(not(test))]
    const fn own_sender(
        &self,
        _slot: usize,
        sender: SimulatedSender<ed25519::PublicKey, deterministic::Context>,
        _plane: Option<Plane>,
    ) -> OwnSender {
        sender
    }

    /// Launches the engine in `spec`'s slot over caller-supplied plane transports.
    ///
    /// `spec`'s signer selects whose key material the engine uses. A twin half sets it to another
    /// participant. The slot names the storage and application, so two halves of one participant
    /// keep entirely separate durable state.
    pub async fn launch_over<Sn, R>(&mut self, spec: LaunchSpec<S>, planes: Planes<Sn, R>)
    where
        Sn: commonware_p2p::Sender<Name = ed25519::PublicKey>,
        R: commonware_p2p::Receiver<Name = ed25519::PublicKey>,
    {
        let launch = self
            .launch_over_racing(spec, planes, future::pending::<()>())
            .await;
        assert!(matches!(launch, Launch::Started));
    }

    async fn launch_over_racing<Sn, R, T>(
        &mut self,
        spec: LaunchSpec<S>,
        planes: Planes<Sn, R>,
        interrupt: impl Future<Output = T>,
    ) -> Launch<T>
    where
        Sn: commonware_p2p::Sender<Name = ed25519::PublicKey>,
        R: commonware_p2p::Receiver<Name = ed25519::PublicKey>,
    {
        let LaunchSpec {
            slot,
            signer,
            label,
            mut reporter,
            transfer,
        } = spec;
        self.ensure_slot(slot);
        reporter.stored = Arc::clone(&self.nodes[slot].stored);

        // A successor's Marshal opens with the adopted epoch, so it misses what an opening engine
        // reported.
        reporter.served = (!self.committee.config.opening()).then(|| Arc::clone(&self.served));
        #[cfg(any(test, feature = "fuzz"))]
        self.check_payment_references(slot);
        let reporter_handle = reporter.clone();
        let committee = &self.committee;

        // Both halves of a twin share the signing participant's one network identity. That makes
        // honest nodes attribute them to a single committee weight.
        let me = self.identities[signer].clone();
        let node = &mut self.nodes[slot];
        let generation = node.generation;
        node.generation += 1;
        let label = label.unwrap_or_else(|| engine_label(slot, generation));

        let application = node.app.clone();
        let engine_context = self.context.child(label);
        #[cfg(test)]
        {
            self.nodes[slot].hooks.task_prefix = Some(engine_context.name().label);
        }
        let config = EngineConfig {
            scheme: committee
                .signers
                .get(signer)
                .unwrap_or(&committee.verifier)
                .clone(),
            protocol: transfer.map_or_else(
                || committee.config.clone(),
                |seal| committee.config.clone().import(&seal).unwrap(),
            ),
            tuning: self.tuning(),
            automaton: application.clone(),
            relay: application,
            reporter,
            strategy: Sequential,
            critical_strategy: Sequential,
            blocker: ClusterBlocker {
                inner: self.oracle.control(me.clone()),
                me,
                callback: self.block_callback.clone(),
            },
            partition_prefix: self.partition_prefix(slot),
            page_cache: page_cache(),
            mailbox_size: self.options.mailbox_size,
        };
        let mut storage_sync_task: Option<Handle<()>> = None;
        let started = if let Some(interval) = self.storage_sync_interval {
            let pending_syncs = PendingSyncs::default();
            let releases = pending_syncs.clone();
            storage_sync_task = Some(engine_context.child("storage_syncs").spawn(
                move |context| async move {
                    loop {
                        context.sleep(interval).await;
                        release_pending_syncs(&releases);
                    }
                },
            ));
            let engine_context = DelayedSyncContext {
                inner: engine_context,
                pending: pending_syncs,
            };
            self.start_engine(engine_context, config, planes, interrupt)
                .await
        } else {
            self.start_engine(engine_context, config, planes, interrupt)
                .await
        };
        match started {
            Ok(mut running) => {
                running.reporter = reporter_handle;
                running.storage_sync_task = storage_sync_task;
                self.nodes[slot].engine = Some(running);
                Launch::Started
            }
            Err(interrupted) => {
                if let Some(task) = storage_sync_task {
                    task.abort();
                }
                Launch::Interrupted(interrupted)
            }
        }
    }

    /// Makes `slot`'s application accept a payment only once a Marshal can serve the L-QC it
    /// references, as a real application must, and refuse it when none can in time. A test's own
    /// check takes precedence.
    #[cfg(any(test, feature = "fuzz"))]
    fn check_payment_references(&self, slot: usize) {
        let context = Arc::new(self.context.child("references"));
        let served = Arc::clone(&self.served);
        self.nodes[slot]
            .app
            .log()
            .lock()
            .validate
            .get_or_insert_with(|| {
                Arc::new(move |payment, _| {
                    let context = Arc::clone(&context);
                    let served = Arc::clone(&served);
                    Box::pin(async move {
                        let Some(reference) = payment.reference() else {
                            return true;
                        };
                        for _ in 0..polls(REFERENCE_TIMEOUT, VIEW_POLL) {
                            if served.lock().contains(&reference) {
                                return true;
                            }
                            context.sleep(VIEW_POLL).await;
                        }
                        false
                    })
                })
            });
    }

    /// Opens and starts one engine, unless `interrupt` resolves first.
    async fn start_engine<E, Sn, R, T>(
        &self,
        context: E,
        config: MockEngineConfig<S>,
        planes: Planes<Sn, R>,
        interrupt: impl Future<Output = T>,
    ) -> Result<RunningEngine<S>, T>
    where
        E: commonware_runtime::Clock
            + CryptoRng
            + Spawner
            + commonware_runtime::Storage
            + commonware_runtime::Metrics,
        Sn: commonware_p2p::Sender<Name = ed25519::PublicKey>,
        R: commonware_p2p::Receiver<Name = ed25519::PublicKey>,
    {
        let engine = select! {
            engine = Box::pin(Engine::open_with(context, config, self.overrides)) => {
                engine.expect("engine must open")
            },
            interrupted = interrupt => return Err(interrupted),
        };
        let proofs = engine.proofs();
        let flusher = engine.flusher();
        Ok(RunningEngine {
            engine: engine.start(planes),
            proofs,
            flusher,
            reporter: ClusterReporter::default(),
            storage_sync_task: None,
        })
    }

    /// Reserves one extra slot for an engine a campaign launches itself and returns its index.
    ///
    /// The slot owns separate durable state, application instance, and scheduling. `salt` makes
    /// the application build a different body for the same chain position. That forces a
    /// key-sharing twin to equivocate as a producer.
    pub fn reserve_slot(&mut self, salt: &'static str) -> usize {
        let application = MockApplication::builder().salt(salt).build();
        Self::apply_production_policy(&application, self.production_policy);
        self.nodes.push(Node::new(application));
        self.nodes.len() - 1
    }

    fn apply_production_policy(application: &MockApplication, production_policy: ProductionPolicy) {
        match production_policy {
            ProductionPolicy::Paused => application.pause_building(),
            ProductionPolicy::Continuous => application.produce_continuously(),
            ProductionPolicy::Once | ProductionPolicy::Every { .. } => {
                application.pause_building();
                application.permit_builds(1);
            }
        }
    }

    fn apply_production_policy_to_all(&self) {
        for node in &self.nodes {
            Self::apply_production_policy(&node.app, self.production_policy);
        }
    }

    /// Crashes one engine uncleanly, leaving its durable partitions intact.
    ///
    /// The engine's reporter is detached before this first yields, so a caller's last observation
    /// of the engine is final even though its tasks may run until the runtime reaps them.
    /// Finality of the engines still running is recorded while this waits for that.
    pub async fn crash(&mut self, index: usize) {
        self.crash_observing(index, None).await;
    }

    /// Crashes one engine like [`Self::crash`], observing only the `honest` survivors when given.
    ///
    /// Twins campaigns only require the surviving honest engines to remain responsive.
    pub(crate) async fn crash_observing(&mut self, index: usize, honest: Option<&[usize]>) {
        let engine = self.nodes[index]
            .engine
            .take()
            .expect("engine must be running");

        #[cfg(test)]
        let task_prefix = self.nodes[index]
            .hooks
            .task_prefix
            .take()
            .expect("running engine must have a task prefix");
        #[cfg(test)]
        assert!(
            count_running_tasks(&self.context, &task_prefix) > 0,
            "engine {index} must have running tasks under {task_prefix} before abort"
        );

        engine.abort();
        if let Some(honest) = honest {
            let survivors = honest
                .iter()
                .copied()
                .filter(|&i| i != index)
                .collect::<Vec<_>>();
            self.observe_finality(&survivors).await;
        } else {
            self.observe_running_finality().await;
        }
        engine.join().await;

        // Let cancelled children release their storage handles before a restart or seal.
        self.context.sleep(Duration::from_millis(1)).await;
        #[cfg(test)]
        {
            let remaining = count_running_tasks(&self.context, &task_prefix);
            assert_eq!(
                remaining, 0,
                "engine {index} must leave no tasks under {task_prefix} after join, found {remaining}"
            );
        }
    }

    /// Restarts a crashed engine over its durable partitions.
    pub async fn restart(&mut self, index: usize) {
        assert!(
            self.nodes[index].engine.is_none(),
            "engine must be crashed before restarting"
        );
        self.launch(LaunchSpec::new(index)).await;
        self.await_ready(&[index]).await;
        self.observe_running_finality().await;
    }

    /// Applies full connectivity between every pair of identities.
    pub async fn heal(&mut self) {
        self.observe_running_finality().await;
        link_all_with(
            &self.oracle,
            &self.identities,
            self.options.latency,
            self.options.jitter,
        )
        .await;
        self.observe_running_finality().await;
    }

    /// Restores lossless links to and from one identity.
    pub async fn heal_node(&mut self, index: usize) {
        self.set_node_success_rate(index, 1.0).await;
    }

    /// Applies one delivery rate to every link to and from one identity.
    pub async fn set_node_success_rate(&mut self, index: usize, success_rate: f64) {
        self.observe_running_finality().await;
        let link = self.options.link(success_rate);
        let node = &self.identities[index];
        for peer in &self.identities {
            if peer == node {
                continue;
            }
            self.replace_link(node.clone(), peer.clone(), link.clone())
                .await;
            self.replace_link(peer.clone(), node.clone(), link.clone())
                .await;
        }
        self.observe_running_finality().await;
    }

    /// Applies one delivery rate to a single directed link.
    pub async fn set_directed_success_rate(&mut self, from: usize, to: usize, success_rate: f64) {
        self.set_link(from, to, self.options.link(success_rate))
            .await;
    }

    /// Replaces the directed link from `from` to `to`.
    pub async fn set_link(&self, from: usize, to: usize, link: Link) {
        self.replace_link(
            self.identities[from].clone(),
            self.identities[to].clone(),
            link,
        )
        .await;
    }

    /// Drops `plane` sends from one engine to one identity.
    #[cfg(test)]
    pub fn block(&self, plane: Plane, from: usize, to: usize) {
        let recipient = self.identities[to].clone();
        let mut blocked = self.nodes[from].hooks.blocked[plane as usize].lock();
        if !blocked.contains(&recipient) {
            blocked.push(recipient);
        }
    }

    /// Restores `plane` sends from one engine to one identity.
    #[cfg(test)]
    pub fn unblock(&self, plane: Plane, from: usize, to: usize) {
        let recipient = &self.identities[to];
        self.nodes[from].hooks.blocked[plane as usize]
            .lock()
            .retain(|blocked| blocked != recipient);
    }

    async fn replace_link(&self, from: ed25519::PublicKey, to: ed25519::PublicKey, link: Link) {
        let _ = self.oracle.remove_link(from.clone(), to.clone()).await;
        self.oracle
            .add_link(from, to, link)
            .await
            .expect("network conditions must be valid");
    }

    /// Severs every link between the two identity groups.
    pub async fn partition(&mut self, left: &[usize], right: &[usize]) {
        self.observe_running_finality().await;
        for &from in left {
            for &to in right {
                let from = self.identities[from].clone();
                let to = self.identities[to].clone();
                let _ = self.oracle.remove_link(from.clone(), to.clone()).await;
                let _ = self.oracle.remove_link(to, from).await;
                self.observe_running_finality().await;
            }
        }
        self.observe_running_finality().await;
    }

    /// Allows every current and future application to build continuously.
    pub fn produce(&mut self) {
        self.production_policy = ProductionPolicy::Continuous;
        self.apply_production_policy_to_all();
    }

    /// Allows every current and future application to build one block.
    pub fn produce_once(&mut self) {
        self.production_policy = ProductionPolicy::Once;
        self.apply_production_policy_to_all();
    }

    /// Allows every application to build one block on every `polls`-th refresh.
    ///
    /// Large topologies use a lower rate. Every producer building on every poll floods a
    /// single-threaded simulation, and those tests exercise topology, not throughput.
    pub fn produce_every(&mut self, polls: usize) {
        self.production_policy = ProductionPolicy::Every {
            interval: polls.max(1),
            polls: 0,
        };
        self.refresh();
    }

    /// Prevents every current and future application from building.
    pub fn stop_producing(&mut self) {
        self.production_policy = ProductionPolicy::Paused;
        self.apply_production_policy_to_all();
    }

    /// Allows every application except the listed producers to build continuously.
    pub fn produce_except(&mut self, paused: &[usize]) {
        self.production_policy = ProductionPolicy::Continuous;
        self.apply_production_policy_to_all();
        for &index in paused {
            self.nodes[index].app.pause_building();
        }
    }

    /// Applies the same delivery conditions to every directed link.
    pub async fn set_network_conditions(
        &mut self,
        latency: Duration,
        jitter: Duration,
        success_rate: f64,
    ) {
        self.observe_running_finality().await;
        let link = Link {
            latency,
            jitter,
            success_rate: success_rate
                .try_into()
                .expect("delivery probability must be valid"),
        };
        let identities = self.identities.clone();
        for from in &identities {
            for to in &identities {
                if from == to {
                    continue;
                }
                self.replace_link(from.clone(), to.clone(), link.clone())
                    .await;
                self.observe_running_finality().await;
            }
        }
        self.observe_running_finality().await;
    }

    /// Advances interval production by one poll.
    pub fn refresh(&mut self) {
        let ProductionPolicy::Every { interval, polls } = &mut self.production_policy else {
            return;
        };
        let permit = polls.is_multiple_of(*interval);
        *polls += 1;
        if permit {
            for node in &self.nodes {
                node.app.permit_builds(1);
            }
        }
    }

    /// Returns the storage partition prefix of `slot`'s engine.
    pub(crate) fn partition_prefix(&self, slot: usize) -> String {
        format!("cluster_{}_{slot}", self.options.seed)
    }

    /// Reads one running node's machine projection.
    pub async fn inspect(&self, index: usize) -> Option<Inspection<Sha256Digest>> {
        match &self.nodes[index].engine {
            Some(engine) => engine.engine.inspector().inspect().await,
            None => None,
        }
    }

    /// Demands durability for every journal append a running engine has admitted.
    ///
    /// The persistence actor syncs a non-urgent (reconstructible) barrier only once a later
    /// demand arrives, so an engine with nothing left to do can hold one pending indefinitely.
    /// Requests collapse into one and never take journal command capacity. Returns `false` when
    /// the engine is not running or its persistence actor stopped.
    pub fn flush(&self, index: usize) -> bool {
        self.nodes[index]
            .engine
            .as_ref()
            .is_some_and(|engine| engine.flusher.flush().is_ok())
    }

    /// Reads one checkpoint retained by a running engine's volatile resolver.
    pub async fn serve(&self, index: usize, view: View) -> Option<Arc<ViewProof<S, Sha256Digest>>> {
        let engine = self.nodes[index].engine.as_ref()?;
        engine.proofs.serve(view).await.ok().flatten()
    }

    /// Returns the durable safety-journal sections retained for one engine.
    #[cfg(test)]
    pub async fn journal_sections(&self, index: usize) -> Vec<u64> {
        let partition = partitions(&self.partition_prefix(index)).journal;
        let mut sections = self
            .context
            .scan(&partition)
            .await
            .unwrap_or_else(|error| panic!("engine {index} journal scan must succeed: {error}"))
            .into_iter()
            .map(|name| {
                let name: [u8; size_of::<u64>()] =
                    name.try_into().unwrap_or_else(|name: Vec<u8>| {
                        panic!("journal blob name must be a u64: {name:?}")
                    });
                u64::from_be_bytes(name)
            })
            .collect::<Vec<_>>();
        sections.sort_unstable();
        sections
    }

    /// Returns the number of checkpoint blobs retained for one engine.
    #[cfg(test)]
    pub async fn checkpoint_blobs(&self, index: usize) -> usize {
        let partition = partitions(&self.partition_prefix(index)).checkpoints;
        self.context
            .scan(&partition)
            .await
            .unwrap_or_else(|error| panic!("engine {index} checkpoint scan must succeed: {error}"))
            .len()
    }

    /// Returns every peer pair recorded by the simulated network's real blocker.
    #[cfg(any(test, feature = "mocks"))]
    pub async fn blocked_peers(&self) -> Vec<(ed25519::PublicKey, ed25519::PublicKey)> {
        self.oracle
            .blocked()
            .await
            .expect("simulated network must be live")
    }

    /// Records monotonic finality progress for the listed nodes.
    pub async fn observe_finality(&mut self, nodes: &[usize]) {
        for &index in nodes {
            let inspection = self
                .inspect(index)
                .await
                .unwrap_or_else(|| panic!("engine {index} must be running"));
            self.nodes[index].finality.observe(index, &inspection);
        }
    }

    async fn observe_running_finality(&mut self) {
        let nodes = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(index, node)| node.engine.as_ref().map(|_| index))
            .collect::<Vec<_>>();
        self.observe_finality(&nodes).await;
    }

    /// Polls the listed nodes every `poll`, granting interval-production credits and observing
    /// finality after each round, until `done` holds for all of them.
    ///
    /// Returns whether `done` held within `timeout / poll` rounds. The budget counts polls, so
    /// the time spent inspecting the nodes is not charged against `timeout`.
    ///
    /// # Panics
    ///
    /// Panics when a listed engine is not running.
    pub async fn wait_until(
        &mut self,
        nodes: &[usize],
        timeout: Duration,
        poll: Duration,
        mut done: impl FnMut(&Inspection<Sha256Digest>) -> bool,
    ) -> bool {
        for _ in 0..polls(timeout, poll) {
            self.refresh();
            self.context.sleep(poll).await;
            let mut reached = true;
            for &index in nodes {
                let inspection = self
                    .inspect(index)
                    .await
                    .unwrap_or_else(|| panic!("engine {index} must be running"));
                if !done(&inspection) {
                    reached = false;
                    break;
                }
            }
            self.observe_finality(nodes).await;
            if reached {
                return true;
            }
        }
        false
    }

    /// Waits until every listed node has durably produced at least `blocks` transaction blocks.
    ///
    /// Topology tests use this to stop synthetic work before waiting for consensus, keeping
    /// their message volume bounded without relying on a wall-clock delay.
    pub async fn wait_produced(&mut self, nodes: &[usize], blocks: u64, timeout: Duration) {
        let reached = self
            .wait_until(nodes, timeout, PROGRESS_POLL, |inspection| {
                inspection.produced_blocks() >= blocks
            })
            .await;
        assert!(
            reached,
            "nodes {nodes:?} must produce {blocks} blocks in time"
        );
    }

    /// Waits until every listed node finalizes `height` on every listed chain, and then until
    /// their finality is [proven](Self::wait_proven).
    pub async fn wait_finalized(
        &mut self,
        nodes: &[usize],
        chains: &[u32],
        height: u64,
        timeout: Duration,
    ) {
        self.wait_finalized_locally(nodes, chains, height, timeout)
            .await;
        self.wait_proven(nodes, timeout).await;
    }

    /// Waits until every listed node finalizes `height` on every listed chain, without waiting for
    /// proofs of it.
    pub async fn wait_finalized_locally(
        &mut self,
        nodes: &[usize],
        chains: &[u32],
        height: u64,
        timeout: Duration,
    ) {
        let reached = self
            .wait_until(nodes, timeout, PROGRESS_POLL, |inspection| {
                chains.iter().all(|&chain| {
                    inspection
                        .chain_progress()
                        .get(chain as usize)
                        .unwrap_or_else(|| panic!("engine must track chain {chain}"))
                        .finalized()
                        .get()
                        >= height
                })
            })
            .await;
        assert!(
            reached,
            "nodes {nodes:?} must finalize height {height} on every chain in {chains:?} in time"
        );
    }

    /// Waits until every listed node reported and adopted an L-QC at or above the view its
    /// committee is in now, and the history records the nodes reported lead from the newest one
    /// back to genesis.
    ///
    /// Local finality alone satisfies neither: Marshal delivers only what portable proofs and
    /// records establish, and no Marshal can fetch what every engine kept to itself.
    pub async fn wait_proven(&mut self, nodes: &[usize], timeout: Duration) {
        let mut target = View::zero();
        for &index in nodes {
            let inspection = self
                .inspect(index)
                .await
                .unwrap_or_else(|| panic!("engine {index} must be running"));
            target = target.max(inspection.view());
        }
        let genesis = genesis_history::<Sha256>(self.committee.config.genesis());
        for _ in 0..polls(timeout, PROGRESS_POLL) {
            self.refresh();
            self.context.sleep(PROGRESS_POLL).await;
            self.observe_finality(nodes).await;
            if nodes
                .iter()
                .any(|&index| self.nodes[index].finality.finality_floor < target)
            {
                continue;
            }
            let stored = nodes
                .iter()
                .map(|&index| self.nodes[index].stored.lock())
                .collect::<Vec<_>>();
            if stored
                .iter()
                .any(|stored| stored.proven.is_none_or(|(view, _)| view < target))
            {
                continue;
            }
            let (_, mut history) = stored
                .iter()
                .filter_map(|stored| stored.proven)
                .max()
                .expect("a node must be listed");
            while history != genesis
                && let Some(parent) = stored
                    .iter()
                    .find_map(|stored| stored.records.get(&history))
            {
                history = *parent;
            }
            if history == genesis {
                return;
            }
        }
        panic!("nodes {nodes:?} must prove view {target} and its history in time");
    }

    /// Waits until every committee engine finalizes `height` on every chain.
    pub async fn wait_finalized_all(&mut self, height: u64, timeout: Duration) {
        let nodes = self.all_nodes();
        let chains = self.all_chains();
        self.wait_finalized(&nodes, &chains, height, timeout).await;
    }

    /// Waits until every listed node reaches `view`.
    pub async fn wait_view(&mut self, nodes: &[usize], view: View, timeout: Duration) {
        let reached = self
            .wait_until(nodes, timeout, VIEW_POLL, |inspection| {
                inspection.view() >= view
            })
            .await;
        assert!(reached, "nodes {nodes:?} must reach view {view} in time");
    }

    /// Observes monotonic local finality every progress poll for `duration`, without granting
    /// interval-production credits.
    pub async fn observe_finality_progress(&mut self, nodes: &[usize], duration: Duration) {
        for _ in 0..polls(duration, PROGRESS_POLL) {
            self.context.sleep(PROGRESS_POLL).await;
            self.observe_finality(nodes).await;
        }
    }
}

/// Returns the static label for the engine launched in `slot` at `generation`.
///
/// Labels must be static and distinct so every engine's tasks and metrics stay distinguishable
/// across slots and restarts. Each label is allocated once per process and kept reachable, so
/// repeated clusters (such as fuzz iterations) reuse it and leak nothing new.
fn engine_label(slot: usize, generation: usize) -> &'static str {
    // Reuse the same static label when the runtime replays a slot and generation.
    static LABELS: LazyLock<Mutex<HashMap<(usize, usize), &'static str>>> =
        LazyLock::new(Default::default);
    LABELS
        .lock()
        .entry((slot, generation))
        .or_insert_with(|| Box::leak(format!("n{slot}g{generation}").into_boxed_str()))
}

/// Returns how many polls of `poll` fit in `budget`, counting a partial poll.
const fn polls(budget: Duration, poll: Duration) -> u128 {
    budget.as_nanos().div_ceil(poll.as_nanos())
}

/// An effectively unlimited per-channel rate quota for test networks.
pub const QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);

/// A per-channel rate quota for test channels whose consumer queues as many messages as the
/// channel admits.
///
/// A receiver's [`capacity`](commonware_p2p::Receiver::capacity) scales with its quota burst, and
/// buffered broadcast and the resolver size their queues from it, so [`QUOTA`] would have them
/// preallocate billions of slots.
pub const BOUNDED_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

/// Starts a simulated network over `identities` and returns its oracle.
pub async fn start_network(
    context: &deterministic::Context,
    identities: Vec<ed25519::PublicKey>,
    max_size: u32,
) -> Oracle<ed25519::PublicKey, deterministic::Context> {
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        NetworkConfig {
            max_size,
            max_peers_per_set: NZUsize!(identities.len()),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        identities,
    )
    .await;
    network.start();
    oracle
}

/// The one-way link latency clusters use unless a scenario picks its own.
pub const DEFAULT_LATENCY: Duration = Duration::from_millis(2);

/// Fully connects every pair of identities with a low-latency lossless link.
pub async fn link_all(
    oracle: &Oracle<ed25519::PublicKey, deterministic::Context>,
    identities: &[ed25519::PublicKey],
) {
    link_all_with(oracle, identities, DEFAULT_LATENCY, Duration::ZERO).await;
}

/// Fully connects every pair of identities with a lossless link of the given latency and jitter.
pub async fn link_all_with(
    oracle: &Oracle<ed25519::PublicKey, deterministic::Context>,
    identities: &[ed25519::PublicKey],
    latency: Duration,
    jitter: Duration,
) {
    let link = Link {
        latency,
        jitter,
        success_rate: probability!(1.0),
    };
    for from in identities {
        for to in identities {
            if from == to {
                continue;
            }
            let _ = oracle
                .add_link(from.clone(), to.clone(), link.clone())
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cluster, ClusterOptions, LaunchSpec, Plane, engine_label};
    use crate::multimmit::mocks::{FnDsa, RecordingReporter};
    use commonware_macros::test_traced;
    use commonware_p2p::{CheckedSender as _, LimitedSender as _, Recipients};
    use commonware_runtime::{Clock as _, Runner as _, deterministic};
    use std::time::Duration;

    #[test_traced]
    fn broadcasts_skip_both_blocked_and_excluded_peers() {
        deterministic::Runner::default().start(|context| async move {
            let mut cluster = Cluster::<FnDsa>::new(&context, ClusterOptions::new(79, 6)).await;
            cluster.ensure_slot(0);
            let (mut sender, _receiver) = cluster.own_planes(0).await.data;

            // Peer 0 sends, the network blocks peer 1, and the message excludes peer 2.
            cluster.block(Plane::Data, 0, 1);
            let checked = sender
                .check(Recipients::AllBut(cluster.identity(2)))
                .unwrap();
            assert_eq!(checked.recipients(), &cluster.identities[3..]);
        });
    }

    #[test]
    fn crashed_engine_reports_nothing_after_the_crash() {
        deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
            let mut cluster = Cluster::<FnDsa>::new(&context, ClusterOptions::new(74, 6)).await;
            cluster.produce();
            let reporters = (0..6)
                .map(|_| RecordingReporter::default())
                .collect::<Vec<_>>();
            for (node, reporter) in reporters.iter().enumerate() {
                cluster
                    .launch(LaunchSpec::new(node).reporter(reporter.clone()))
                    .await;
            }
            cluster.await_ready(&cluster.all_nodes()).await;

            // Crash each node while the committee is busy. Anything an engine reports after its
            // crash is requested would come from an aborted process.
            for node in (0..6).cycle().take(12) {
                context.sleep(Duration::from_millis(50)).await;
                let reported = reporters[node].len();
                cluster.crash(node).await;
                assert_eq!(
                    reporters[node].len(),
                    reported,
                    "engine {node} must report no activity after its crash"
                );
                cluster
                    .launch(LaunchSpec::new(node).reporter(reporters[node].clone()))
                    .await;
                cluster.await_ready(&[node]).await;
            }
        });
    }

    #[test]
    fn engine_labels_are_interned_per_slot_and_generation() {
        let label = engine_label(3, 1);
        assert_eq!(label, "n3g1");
        assert!(std::ptr::eq(label, engine_label(3, 1)));
        assert_ne!(label, engine_label(1, 3));
    }

    #[test]
    fn reserved_slots_own_every_per_node_control() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut cluster = Cluster::<FnDsa>::new(&context, ClusterOptions::new(79, 6)).await;
            let reserved = cluster.reserve_slot("reserved");
            cluster.ensure_slot(reserved + 1);
            assert_eq!(cluster.nodes.len(), reserved + 2);
            for slot in [reserved, reserved + 1] {
                for plane in [Plane::Data, Plane::Consensus, Plane::Certificates] {
                    cluster.block(plane, slot, 2);
                    cluster.unblock(plane, slot, 2);
                }
            }
        });
    }
}
