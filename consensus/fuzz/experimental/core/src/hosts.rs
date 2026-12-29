//! Consensus harnesses with one simulated machine per validator.
//!
//! A [`Cluster`] lays a consensus run out over the hosts of
//! [`deterministic::Runner::orchestrate`]. The simulated network ([`commonware_p2p::simulated`])
//! and the harness tasks that must outlive a crash (monitors, schedulers, fault drivers,
//! reporters) run on one host that never crashes, the simulator host ([`SIMULATOR`]); validator
//! `i` and every component that holds its sender or receiver run on a host of its own
//! ([`validator_ip`]). A validator's host owns the validator's tasks, storage and metrics, so a
//! crash stops every task the validator started, whether the harness tracks it or not, and the
//! runtime itself decides what the validator's storage keeps.
//!
//! # The crash barrier
//!
//! `Host::crash` does not reach the simulated network, which runs on the simulator host: the
//! network keeps the crashed validator's registration, its peer sets and its traffic in flight,
//! and a clone of its sender held outside its host still sends as the validator.
//! [`Cluster::crash_now`] therefore crashes the host and, in the same step with no `.await`
//! between, resets the validator's peer sets in the network (`Control::reset_peer_sets`). When the
//! network handles the reset, which it queued in that step, it delivers what is due and discards
//! the traffic still in flight to and from the validator; everything it delivers was sent before
//! the crash. Because the validator then tracks no peer set, no pair with it can connect: nothing
//! reaches it and nothing leaves in its name until it restarts. A message that reached a
//! survivor's mailbox before the crash stays there.
//!
//! [`Cluster::restart`] restarts the host, registers channels 0, 1 and 2 of the validator again,
//! which replaces their mailboxes and revokes every sender of them from the previous incarnation,
//! and then tracks the peer set again through the validator's own manager (`Control::manager`).
//! The caller then starts the engine on the new channels. A channel registered through
//! [`Cluster::oracle`] is the caller's to register again.
//!
//! A component that holds a validator's sender or receiver (a splitter, a clog or slow wrapper, a
//! Byzantine forwarder) runs on that validator's host, so it stops with it. Monitors, schedulers
//! and fault drivers run on the simulator host ([`Cluster::harness`]) or in the orchestration
//! future, so they outlive every crash; a crash called from a task of the host it crashes panics.
//!
//! # Torn plans
//!
//! Each validator host has a [`TornCrash`] plan armed on its own storage. The plan is drawn when the
//! host starts and again at every restart ([`draw_plan`]), so every write of an incarnation carries
//! the policy of the crash that ends it: a write takes its fault policy when it is issued, and a
//! restart would otherwise keep the previous incarnation's policy. At the crash the runtime settles
//! the host's storage under that policy (`Host::crash`): every synced byte stays, and of each
//! unsynced write a clean plan keeps nothing, a whole plan keeps everything, and a torn plan keeps
//! the subset the runtime draws at the plan's retention ([`PartialWriteMode::Subset`]). A drawn
//! plan never uses the runtime's prefix mode: its run of kept bytes ends at the first failed draw,
//! and a paged writer rewrites a page from its start, so that run almost always stays inside bytes
//! that are already durable. The runtime keeps no unsynced resize (the plan arms no resize fault,
//! which would also fail resizes). No other host's storage changes. Arming a plan
//! replaces the host's whole fault config, so a storage config set on the runner does not reach a
//! validator host.
//!
//! # Reads across a crash
//!
//! [`Cluster::image`] reads a blob's durable contents on a crashed host and on a running one, and
//! [`Cluster::journaled_votes`] reads a voter journal on the restarted host before the engine opens
//! it. [`Cluster::metrics`] joins the encoded metrics of every running host: each host has a
//! registry of its own, and a crashed host has none until it restarts. A harness that reads or
//! changes a crashed validator's storage through the storage API visits it:
//! [`Cluster::open_storage`] restarts the host with no channel, no peer set and a clean plan, and
//! [`Cluster::close_storage`] crashes it again behind the barrier, so the validator stays
//! unreachable throughout.

use crate::{
    JournaledVotes, NAMESPACE, NetworkChannels, PublicKeyOf, default_link,
    simplex::Simplex,
    single_node_tear::{self, WHOLE_CRASH_ODDS},
    start_network,
    torn_crash::{CLEAN_CRASH_ODDS, TornCrash},
    utils::{Action, link_peers, register},
    yielding_sync,
};
use commonware_p2p::{
    Manager as _, Provider as _,
    simulated::{Link, Oracle},
};
use commonware_runtime::{
    Metrics as _, Supervisor as _,
    deterministic::{self, Host, PartialWriteMode, World},
};
use commonware_utils::{FuzzRng, ordered::Set};
use rand::{Rng, RngExt as _};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

/// The address of the simulator host, which runs the simulated network and the harness.
pub const SIMULATOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

/// The largest committee a [`Cluster`] lays out: one host per validator in `10.0.1.0/24`.
pub const MAX_VALIDATORS: usize = 254;

/// The plan of a visit to a crashed validator's storage ([`Cluster::open_storage`]): clean, so the
/// crash that ends the visit keeps only what it synced, with no wait.
pub const VISIT_PLAN: TornCrash = TornCrash {
    torn: false,
    mode: PartialWriteMode::Subset,
    retention: 0,
    wait: Duration::ZERO,
};

/// The address of validator `index`'s host.
///
/// # Panics
///
/// Panics when `index` is not below [`MAX_VALIDATORS`].
pub fn validator_ip(index: usize) -> IpAddr {
    assert!(
        index < MAX_VALIDATORS,
        "validator {index} has no host address"
    );
    let host = u8::try_from(index + 1).expect("a validator index below the maximum fits a byte");
    IpAddr::V4(Ipv4Addr::new(10, 0, 1, host))
}

/// The class of a host crash: what it keeps of the unsynced writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Nothing.
    Clean,
    /// Everything.
    Whole,
    /// What the runtime draws at the plan's retention.
    Torn,
}

/// Number of equally likely draws [`class`] maps.
const CLASS_DRAWS: u16 = CLEAN_CRASH_ODDS as u16 * WHOLE_CRASH_ODDS as u16;

/// The class of draw `draw` in `0..CLASS_DRAWS`: clean for 1 in [`CLEAN_CRASH_ODDS`] draws, whole
/// for 1 in [`WHOLE_CRASH_ODDS`], torn for the rest.
const fn class(draw: u16) -> Class {
    let clean = CLASS_DRAWS / CLEAN_CRASH_ODDS as u16;
    let whole = CLASS_DRAWS / WHOLE_CRASH_ODDS as u16;
    if draw < clean {
        Class::Clean
    } else if draw < clean + whole {
        Class::Whole
    } else {
        Class::Torn
    }
}

/// Draws the plan of a validator host's next crash: clean with odds 1 in [`CLEAN_CRASH_ODDS`]
/// (retention 0), whole with odds 1 in [`WHOLE_CRASH_ODDS`] (retention 100), torn otherwise
/// (retention 0 to 100); in [`PartialWriteMode::Subset`], as [`TornCrash::draw`] draws; and a
/// wait before the crash of 0 to `turns` milliseconds, which at one millisecond per executor turn
/// lands the crash at a drawn point of a sync suspended for `turns` turns.
///
/// [`TornCrash::draw`] keeps its own odds for the drivers that crash a whole runtime.
pub fn draw_plan(rng: &mut impl Rng, turns: u32) -> TornCrash {
    let (torn, retention) = match class(rng.random_range(0..CLASS_DRAWS)) {
        Class::Clean => (false, 0),
        Class::Whole => (true, 100),
        Class::Torn => (true, rng.random_range(0..=100u8)),
    };
    let wait = Duration::from_millis(rng.random_range(0..=u64::from(turns)));
    TornCrash {
        torn,
        mode: PartialWriteMode::Subset,
        retention,
        wait,
    }
}

/// Joins the encoded metrics of several hosts into one text, one host after another.
///
/// The result is for the line-scanning oracles (`state_bounds::gauge`, `progress::voter_gauges`),
/// not one valid OpenMetrics exposition: each host's text keeps its own family lines and its own
/// `# EOF`, so a standard parser may stop at the first host; such a reader takes each host's
/// encoding instead. A metric labelled per validator appears once, on its host, so a scanner
/// picks the engine by its label; a metric every host registers under the same name and labels,
/// such as the runtime's own, appears once per host and is ambiguous in the joined text.
pub fn join_metrics(encodings: impl IntoIterator<Item = String>) -> String {
    let mut joined = String::new();
    for encoding in encodings {
        joined.push_str(&encoding);
        if !joined.is_empty() && !joined.ends_with('\n') {
            joined.push('\n');
        }
    }
    joined
}

/// A validator's host and its current incarnation.
struct Machine {
    host: Host,
    /// The root context of the running incarnation; `None` while the host is down.
    context: Option<deterministic::Context>,
    incarnation: u32,
    plan: TornCrash,
}

/// A consensus run with the simulated network and the harness on one host and each validator on
/// a host of its own (see the [module documentation](self)).
pub struct Cluster<P: Simplex> {
    world: World,
    harness: deterministic::Context,
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: Vec<PublicKeyOf<P>>,
    machines: Vec<Machine>,
    plans: FuzzRng,
}

impl<P: Simplex> Cluster<P> {
    /// Starts the simulator host with the simulated network of `n` validators and a host for
    /// each validator, draws and arms each validator host's torn plan from `plans`, registers
    /// channels 0, 1 and 2 of every validator on its own host (receivers through
    /// [`crate::clog::wrap`], as [`crate::setup_network`] does), and links every pair with
    /// [`default_link`]. Returns the cluster, the validators' schemes and their channels, in
    /// validator order.
    ///
    /// # Panics
    ///
    /// Panics when `n` is zero or above [`MAX_VALIDATORS`], when an address is already in use, or
    /// inside a [`single_node_tear::scope`]: the runtime tears a host's storage itself, and the
    /// scope's shadow, which names blobs without their host, would tear it again.
    pub async fn start(
        world: World,
        n: u32,
        plans: FuzzRng,
    ) -> (Self, Vec<P::Scheme>, Vec<NetworkChannels<PublicKeyOf<P>>>) {
        Self::start_with_hook(world, n, plans, |_, _| {}).await
    }

    /// [`Self::start`] with `before_register` called on the simulator host's root context and the
    /// validators' public keys once the simulated network runs, before any channel is registered
    /// and any pair is linked. A network fault attached there (a clog plan through
    /// [`crate::clog::attach`], slow links through [`crate::slow::attach`], the pair hold of a
    /// gray failure or a rollback) reaches every receiver the cluster wraps and every link it
    /// installs, at the start and at each [`Self::restart`] and [`Self::relink`], since those
    /// register through [`crate::clog::wrap`] and link through [`crate::slow::link`]. A task the
    /// hook spawns on the context runs on the simulator host and outlives every crash.
    ///
    /// # Panics
    ///
    /// Panics as [`Self::start`] does.
    pub async fn start_with_hook(
        world: World,
        n: u32,
        plans: FuzzRng,
        before_register: impl FnOnce(&deterministic::Context, &[PublicKeyOf<P>]),
    ) -> (Self, Vec<P::Scheme>, Vec<NetworkChannels<PublicKeyOf<P>>>) {
        assert!(
            single_node_tear::current().is_none(),
            "hosts: a cluster cannot run inside a single-node tear scope"
        );
        let simulator = world.host(SIMULATOR);
        let mut harness = simulator.context();
        let (participants, schemes) = P::setup(&mut harness, NAMESPACE, n);
        let oracle = start_network::<P>(&harness, &participants).await;
        let machines = (0..participants.len())
            .map(|index| {
                let host = world.host(validator_ip(index));
                let context = host.context();
                Machine {
                    host,
                    context: Some(context),
                    incarnation: 0,
                    plan: TornCrash {
                        torn: false,
                        mode: PartialWriteMode::Subset,
                        retention: 0,
                        wait: Duration::ZERO,
                    },
                }
            })
            .collect();
        let mut cluster = Self {
            world,
            harness,
            oracle,
            participants,
            machines,
            plans,
        };
        before_register(&cluster.harness, &cluster.participants);
        let mut channels = Vec::with_capacity(cluster.participants.len());
        for index in 0..cluster.participants.len() {
            cluster.arm_next(index);
            channels.push(cluster.register(index).await);
        }
        link_peers(
            &mut cluster.oracle,
            &cluster.participants,
            Action::Link(default_link()),
            None,
        )
        .await;
        (cluster, schemes, channels)
    }

    /// The world of the run: its clock, its random stream and its audit log.
    pub const fn world(&self) -> &World {
        &self.world
    }

    /// The root context of the simulator host, for harness tasks that outlive every crash.
    pub const fn harness(&self) -> &deterministic::Context {
        &self.harness
    }

    /// The control handle of the simulated network.
    pub const fn oracle(&self) -> &Oracle<PublicKeyOf<P>, deterministic::Context> {
        &self.oracle
    }

    /// The validators' public keys, in validator order.
    pub fn participants(&self) -> &[PublicKeyOf<P>] {
        &self.participants
    }

    /// Whether validator `index`'s host is running.
    pub fn is_up(&self, index: usize) -> bool {
        self.machines[index].context.is_some()
    }

    /// The root context of validator `index`'s running incarnation.
    ///
    /// # Panics
    ///
    /// Panics while the host is down.
    pub fn node(&self, index: usize) -> &deterministic::Context {
        self.machines[index]
            .context
            .as_ref()
            .unwrap_or_else(|| panic!("hosts: validator {index} is down"))
    }

    /// The incarnation of validator `index`: 0 at start, one more after each restart.
    pub fn incarnation(&self, index: usize) -> u32 {
        self.machines[index].incarnation
    }

    /// The torn plan of validator `index`'s next crash.
    pub fn plan(&self, index: usize) -> TornCrash {
        self.machines[index].plan
    }

    /// Arms `plan` on validator `index`'s storage for its next crash, in place of the drawn one.
    /// Writes issued before keep the policy they were issued with.
    ///
    /// # Panics
    ///
    /// Panics while the host is down.
    pub fn arm(&mut self, index: usize, plan: TornCrash) {
        plan.arm(self.node(index));
        self.machines[index].plan = plan;
    }

    /// Draws and arms the plan of validator `index`'s next crash.
    fn arm_next(&mut self, index: usize) {
        let plan = draw_plan(&mut self.plans, yielding_sync::turns());
        self.arm(index, plan);
    }

    /// Registers channels 0, 1 and 2 of validator `index` on its running host.
    async fn register(&mut self, index: usize) -> NetworkChannels<PublicKeyOf<P>> {
        let validator = self.participants[index].clone();
        let context = self.machines[index]
            .context
            .as_ref()
            .unwrap_or_else(|| panic!("hosts: validator {index} is down"));
        register(context, &mut self.oracle, std::slice::from_ref(&validator))
            .await
            .remove(&validator)
            .expect("hosts: the registration returned no channels")
    }

    /// Sets every directed link between two validators to `link`, adding the missing ones.
    pub async fn relink(&mut self, link: Link) {
        link_peers(
            &mut self.oracle,
            &self.participants,
            Action::Update(link),
            None,
        )
        .await;
    }

    /// Waits for the plan's wait, then crashes validator `index` behind the crash barrier
    /// ([`Self::crash_now`]). Returns false when the host was down already.
    pub async fn crash(&mut self, index: usize) -> bool {
        if !self.is_up(index) {
            return false;
        }
        self.machines[index].plan.wait(&self.world).await;
        self.crash_now(index)
    }

    /// Crashes validator `index` at once, behind the crash barrier: `Host::crash` stops every
    /// task of the host and settles its storage under its armed plan, and in the same step the
    /// network resets the validator's peer sets, so the traffic in flight to and from it is
    /// discarded and no sender of it, wherever held, reaches anyone. Returns false when the host
    /// was down already.
    ///
    /// Call it from the orchestration future or from a task on the simulator host.
    pub fn crash_now(&mut self, index: usize) -> bool {
        if !self.crash_host(index) {
            return false;
        }
        self.oracle
            .control(self.participants[index].clone())
            .reset_peer_sets();
        true
    }

    /// Crashes the host of validator `index` with no barrier.
    fn crash_host(&mut self, index: usize) -> bool {
        let machine = &mut self.machines[index];
        if machine.context.take().is_none() {
            return false;
        }
        machine.host.crash();
        true
    }

    /// Restarts validator `index` on its durable storage, crashing it behind the barrier first if
    /// it runs: draws and arms the plan of its next crash, registers channels 0, 1 and 2 again,
    /// which replaces their mailboxes and revokes every sender of them from the previous
    /// incarnation, and tracks the validators' peer set again through the validator's own
    /// manager. Returns the new channels.
    ///
    /// # Panics
    ///
    /// Panics when the network has stopped, or when the validator does not track the validators'
    /// peer set afterwards.
    ///
    /// Call it from the orchestration future or from a task on the simulator host.
    pub async fn restart(&mut self, index: usize) -> NetworkChannels<PublicKeyOf<P>> {
        self.crash_now(index);
        let machine = &mut self.machines[index];
        machine.context = Some(machine.host.restart());
        machine.incarnation += 1;
        self.arm_next(index);
        let channels = self.register(index).await;
        let peers = Set::from_iter_dedup(self.participants.iter().cloned());
        let mut manager = self
            .oracle
            .control(self.participants[index].clone())
            .manager();
        assert!(
            manager.track(0, peers.clone()).accepted(),
            "hosts: the network stopped before validator {index} restarted"
        );
        // The network handles commands in order, so the read sees the track above.
        let tracked = manager.peer_set(0).await;
        assert!(
            tracked.is_some_and(|tracked| tracked.primary == peers),
            "hosts: validator {index} does not track the validators after its restart"
        );
        channels
    }

    /// Restarts the host of the crashed validator `index` on its durable storage for a visit
    /// to that storage only: no channel is registered and no peer set tracked, so the network
    /// reaches nothing through the validator, and the host runs no task. The visit arms a clean
    /// plan ([`VISIT_PLAN`]) and draws none from the plan stream, so [`Self::close_storage`]
    /// keeps only what the visit synced. Returns the host's root context. The incarnation does
    /// not change.
    ///
    /// # Panics
    ///
    /// Panics while the host runs.
    pub fn open_storage(&mut self, index: usize) -> &deterministic::Context {
        let machine = &mut self.machines[index];
        assert!(
            machine.context.is_none(),
            "hosts: validator {index} runs, so its storage is its engine's"
        );
        machine.context = Some(machine.host.restart());
        self.arm(index, VISIT_PLAN);
        self.node(index)
    }

    /// Ends a visit of validator `index`'s storage ([`Self::open_storage`]): crashes its host
    /// behind the crash barrier under the visit's clean plan, so the validator is down again
    /// until [`Self::restart`]. Returns false when the host was down already.
    ///
    /// Call it from the orchestration future or from a task on the simulator host.
    pub fn close_storage(&mut self, index: usize) -> bool {
        self.crash_now(index)
    }

    /// The durable contents of blob `name` in `partition` on validator `index`'s host: the image
    /// a crash left while the host is down, its synced contents while it runs. `None` when the
    /// blob is missing or its header does not resolve.
    pub fn image(&self, index: usize, partition: &str, name: &[u8]) -> Option<Vec<u8>> {
        self.machines[index].host.logical_blob(partition, name)
    }

    /// A digest of validator `index`'s storage (`Host::storage_audit`): the running incarnation's,
    /// or the image a crash left while the host is down.
    pub fn storage_audit(&self, index: usize) -> [u8; 4] {
        self.machines[index].host.storage_audit()
    }

    /// Reads the voter journal in `partition` on validator `index`'s running host, with
    /// [`crate::journaled_votes`]. Call it after [`Self::restart`] and before the restarted engine
    /// opens the journal: the crash revoked every handle of the previous incarnation, so the read
    /// opens the journal at once. `read` names the read within the run.
    ///
    /// # Panics
    ///
    /// Panics while the host is down, or when the journal cannot be read.
    pub async fn journaled_votes(
        &self,
        index: usize,
        scheme: &P::Scheme,
        partition: &str,
        read: u64,
    ) -> JournaledVotes {
        let context = self
            .node(index)
            .child("durability")
            .with_attribute("public_key", &self.participants[index]);
        crate::journaled_votes::<P>(context, scheme, partition, read).await
    }

    /// The encoded metrics of the simulator host and of every running validator host, joined
    /// for the line-scanning oracles ([`join_metrics`], which says what the text is not). A
    /// crashed host contributes nothing: its registry is gone, and its restart starts an empty
    /// one.
    pub fn metrics(&self) -> String {
        join_metrics(
            std::iter::once(&self.harness)
                .chain(
                    self.machines
                        .iter()
                        .filter_map(|machine| machine.context.as_ref()),
                )
                .map(|context| context.encode()),
        )
    }

    /// The encoded metrics of validator `index`'s running host; `None` while it is down.
    pub fn metrics_of(&self, index: usize) -> Option<String> {
        self.machines[index]
            .context
            .as_ref()
            .map(|context| context.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CertifyChoice, DEFAULT_MAILBOX_SIZE, ReporterWiring, build_validator_with_reporter, clog,
        durability::{ReportedArtifacts, check_reported_durable},
        simplex::SimplexCertificateMock,
        slow,
        state_bounds::{self, CURRENT_VIEW, Node},
        yielding_sync::SYNC_SUSPEND_TURNS,
    };
    use commonware_consensus::{
        Handoff,
        simplex::{
            ForwardPolicy,
            mocks::{relay, reporter},
        },
        types::{TermLength, ViewDelta},
    };
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_p2p::{Receiver as _, Recipients, Sender as _, simulated};
    use commonware_runtime::{
        Blob as _, Clock as _, ReadOptions, Spawner as _, Storage as _, WriteOptions,
    };
    use commonware_utils::{NZU32, probability, sync::Mutex};
    use std::{
        panic::{self, AssertUnwindSafe},
        sync::Arc,
        time::SystemTime,
    };

    type P = SimplexCertificateMock;
    type Key = PublicKeyOf<P>;

    const VALIDATORS: u32 = 4;
    const TIMEOUT: Duration = Duration::from_secs(120);

    fn runner(seed: u64) -> deterministic::Runner {
        deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(seed)
                .with_timeout(Some(TIMEOUT)),
        )
    }

    fn plans(seed: u64) -> FuzzRng {
        FuzzRng::new(seed.to_be_bytes().to_vec())
    }

    fn panic_message(f: impl FnOnce()) -> String {
        let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("the check passes");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(ToString::to_string))
            .unwrap_or_default()
    }

    fn millis(elapsed: Duration) -> u64 {
        u64::try_from(elapsed.as_millis()).expect("a run lasts less than u64 milliseconds")
    }

    fn since(clock: &impl commonware_runtime::Clock, base: SystemTime) -> Duration {
        clock
            .current()
            .duration_since(base)
            .expect("the clock never goes back")
    }

    #[test]
    fn validator_hosts_have_distinct_addresses_apart_from_the_simulator() {
        let mut addresses: Vec<IpAddr> = (0..MAX_VALIDATORS).map(validator_ip).collect();
        addresses.push(SIMULATOR);
        addresses.sort();
        addresses.dedup();
        assert_eq!(addresses.len(), MAX_VALIDATORS + 1);
        assert!(panic::catch_unwind(|| validator_ip(MAX_VALIDATORS)).is_err());
    }

    #[test]
    fn crash_classes_have_their_documented_odds() {
        let count = |wanted: Class| {
            (0..CLASS_DRAWS)
                .filter(|draw| class(*draw) == wanted)
                .count()
        };
        let draws = usize::from(CLASS_DRAWS);
        assert_eq!(count(Class::Clean), draws / usize::from(CLEAN_CRASH_ODDS));
        assert_eq!(count(Class::Whole), draws / usize::from(WHOLE_CRASH_ODDS));
        assert_eq!(
            count(Class::Torn),
            draws - draws / usize::from(CLEAN_CRASH_ODDS) - draws / usize::from(WHOLE_CRASH_ODDS)
        );
    }

    #[test]
    fn drawn_plans_stay_within_their_bounds() {
        let mut rng = commonware_utils::test_rng();
        for _ in 0..256 {
            let plan = draw_plan(&mut rng, SYNC_SUSPEND_TURNS);
            assert_eq!(plan.mode, PartialWriteMode::Subset);
            assert!(plan.retention <= 100);
            assert!(plan.wait <= Duration::from_millis(u64::from(SYNC_SUSPEND_TURNS)));
            if !plan.torn {
                assert_eq!(plan.retention, 0, "a clean plan retains nothing");
            }
        }
        assert_eq!(draw_plan(&mut rng, 0).wait, Duration::ZERO);
    }

    #[test]
    fn joined_metrics_keep_each_hosts_samples() {
        let joined = join_metrics([
            format!("# TYPE a_{CURRENT_VIEW} gauge\na_{CURRENT_VIEW}{{index=\"0\"}} 3\n# EOF\n"),
            String::new(),
            format!("b_{CURRENT_VIEW}{{index=\"1\"}} 5"),
            format!("c_{CURRENT_VIEW}{{index=\"2\"}} 7\n"),
        ]);
        assert_eq!(
            state_bounds::gauge(&joined, CURRENT_VIEW, &Node::index(0)),
            3
        );
        assert_eq!(
            state_bounds::gauge(&joined, CURRENT_VIEW, &Node::index(1)),
            5
        );
        assert_eq!(
            state_bounds::gauge(&joined, CURRENT_VIEW, &Node::index(2)),
            7
        );
    }

    #[test]
    fn a_cluster_refuses_a_single_node_tear_scope() {
        let message = panic_message(|| {
            let _shadow = crate::single_node_tear::scope();
            runner(7).orchestrate(|world| async move {
                Cluster::<P>::start(world, VALIDATORS, plans(7)).await;
            });
        });
        assert!(
            message.starts_with("hosts: a cluster cannot run inside a single-node tear scope"),
            "unexpected failure: {message}"
        );
    }

    /// The validator the barrier runs crash.
    const CRASHED: usize = 1;
    /// The validator that reads its mailbox only after the crash.
    const LATE: usize = 0;
    /// The validator that also sends to [`CRASHED`] alone.
    const CALLER: usize = 2;
    /// Every stream sends at each multiple of this period.
    const PERIOD: Duration = Duration::from_millis(10);
    const SEND_FROM: Duration = Duration::from_millis(100);
    /// Half a period off the send grid, so no message falls due within a few executor cycles of
    /// the crash and the split into "due before" and "in flight" does not depend on the order of
    /// tasks within a cycle.
    const CRASH_AT: Duration = Duration::from_millis(1_005);
    const LATE_READ_AT: Duration = Duration::from_millis(1_500);
    const _: () = assert!(
        LATE_READ_AT.as_millis() > CRASH_AT.as_millis(),
        "the late reader reads only after the crash"
    );
    const RESTART_AT: Duration = Duration::from_millis(2_005);
    const SEND_UNTIL: Duration = Duration::from_millis(3_000);
    const SHORT_LINK: Duration = Duration::from_millis(200);
    /// Longer than the downtime, so traffic in flight at the crash would still be due after the
    /// restart.
    const LONG_LINK: Duration = Duration::from_millis(1_500);
    const _: () = assert!(
        LONG_LINK.as_millis() > RESTART_AT.as_millis() - CRASH_AT.as_millis(),
        "the long link outlasts the downtime"
    );
    const _: () = assert!(
        SEND_FROM.as_millis() + SHORT_LINK.as_millis() < CRASH_AT.as_millis(),
        "with the short link, messages fall due before the crash"
    );

    #[derive(Clone, Copy)]
    enum Crash {
        Barrier,
        NoBarrier,
    }

    /// Whom a stream sends to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum To {
        /// `Recipients::All`, which the sender resolves from its own peer list.
        All,
        /// Every validator but the origin, named one by one: only the network filters them.
        Others,
        /// [`CRASHED`] alone: only the network filters it.
        Crashed,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Sent {
        origin: usize,
        incarnation: u32,
        clone: bool,
        to: To,
        at: u64,
        accepted: Vec<usize>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Read {
        reader: usize,
        incarnation: u32,
        origin: usize,
        origin_incarnation: u32,
        clone: bool,
        sent: u64,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct Traffic {
        sent: Vec<Sent>,
        read: Vec<Read>,
        crash: u64,
        restart: u64,
    }

    type Log = Arc<Mutex<Traffic>>;

    fn payload(origin: usize, incarnation: u32, clone: bool, at: u64) -> Vec<u8> {
        let mut payload = vec![
            u8::from(clone),
            u8::try_from(origin).expect("a small committee"),
            u8::try_from(incarnation).expect("a few restarts"),
        ];
        payload.extend_from_slice(&at.to_be_bytes());
        payload
    }

    /// Who sends to whom: a validator's incarnation, or a clone of its sender held on the
    /// simulator host.
    #[derive(Clone, Copy)]
    struct Speaker {
        origin: usize,
        incarnation: u32,
        clone: bool,
        to: To,
        from: Duration,
    }

    /// Sends from `sender` to `speaker.to` at every multiple of [`PERIOD`] from `speaker.from` to
    /// [`SEND_UNTIL`], and logs each send with the recipients the sender accepted.
    fn speak(
        context: deterministic::Context,
        mut sender: simulated::Sender<Key, deterministic::Context>,
        speaker: Speaker,
        base: SystemTime,
        participants: Arc<Vec<Key>>,
        log: Log,
    ) {
        let first = millis(speaker.from).div_ceil(millis(PERIOD));
        context.spawn(move |context| async move {
            for tick in first.. {
                let at = Duration::from_millis(tick * millis(PERIOD));
                if at > SEND_UNTIL {
                    break;
                }
                context.sleep_until(base + at).await;
                let at = millis(since(&context, base));
                let recipients = match speaker.to {
                    To::All => Recipients::All,
                    To::Others => Recipients::Some(
                        participants
                            .iter()
                            .enumerate()
                            .filter(|(index, _)| *index != speaker.origin)
                            .map(|(_, key)| key.clone())
                            .collect(),
                    ),
                    To::Crashed => Recipients::One(participants[CRASHED].clone()),
                };
                let accepted = sender
                    .send(
                        recipients,
                        payload(speaker.origin, speaker.incarnation, speaker.clone, at),
                        false,
                    )
                    .iter()
                    .map(|key| {
                        participants
                            .iter()
                            .position(|participant| participant == key)
                            .expect("a participant")
                    })
                    .collect();
                log.lock().sent.push(Sent {
                    origin: speaker.origin,
                    incarnation: speaker.incarnation,
                    clone: speaker.clone,
                    to: speaker.to,
                    at,
                    accepted,
                });
            }
        });
    }

    /// Reads `receiver` from `start` on, and logs each message.
    fn listen(
        context: deterministic::Context,
        mut receiver: clog::Receiver<Key>,
        reader: usize,
        incarnation: u32,
        start: Option<SystemTime>,
        log: Log,
    ) {
        context.spawn(move |context| async move {
            if let Some(start) = start {
                context.sleep_until(start).await;
            }
            while let Ok((_, message)) = receiver.recv().await {
                let bytes: &[u8] = message.as_ref();
                let sent = u64::from_be_bytes(bytes[3..11].try_into().expect("eight bytes"));
                log.lock().read.push(Read {
                    reader,
                    incarnation,
                    origin: usize::from(bytes[1]),
                    origin_incarnation: u32::from(bytes[2]),
                    clone: bytes[0] == 1,
                    sent,
                });
            }
        });
    }

    /// The focused barrier run, on the layer's own setup: every validator sends to all every
    /// [`PERIOD`] over links of `link` with no jitter, and [`CALLER`] also sends to [`CRASHED`]
    /// alone; [`LATE`] reads its mailbox only from [`LATE_READ_AT`]; [`CRASHED`] crashes at
    /// [`CRASH_AT`] and restarts at [`RESTART_AT`]; a clone of its sender, taken before the crash
    /// and held on the simulator host, sends to every other validator by name from the crash on.
    /// Returns the traffic and the auditor state.
    fn barrier_run(crash: Crash, link: Duration, seed: u64) -> (Traffic, String) {
        runner(seed).orchestrate(move |world| async move {
            let base = world.current();
            let (mut cluster, _, channels) =
                Cluster::<P>::start(world.clone(), VALIDATORS, plans(seed)).await;
            cluster
                .relink(Link {
                    latency: link,
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                })
                .await;
            let participants = Arc::new(cluster.participants().to_vec());
            let log = Log::default();
            for (index, ((sender, receiver), _, _)) in channels.into_iter().enumerate() {
                let side = match index {
                    CRASHED => Some((
                        cluster.harness().child("clone"),
                        Speaker {
                            origin: CRASHED,
                            incarnation: 0,
                            clone: true,
                            to: To::Others,
                            from: CRASH_AT,
                        },
                    )),
                    CALLER => Some((
                        cluster.node(CALLER).child("caller"),
                        Speaker {
                            origin: CALLER,
                            incarnation: 0,
                            clone: false,
                            to: To::Crashed,
                            from: SEND_FROM,
                        },
                    )),
                    _ => None,
                };
                if let Some((context, speaker)) = side {
                    speak(
                        context,
                        sender.clone(),
                        speaker,
                        base,
                        participants.clone(),
                        log.clone(),
                    );
                }
                let speaker = Speaker {
                    origin: index,
                    incarnation: 0,
                    clone: false,
                    to: To::All,
                    from: SEND_FROM,
                };
                speak(
                    cluster.node(index).child("speaker"),
                    sender,
                    speaker,
                    base,
                    participants.clone(),
                    log.clone(),
                );
                let start = (index == LATE).then(|| base + LATE_READ_AT);
                listen(
                    cluster.node(index).child("listener"),
                    receiver,
                    index,
                    0,
                    start,
                    log.clone(),
                );
            }

            world.sleep_until(base + CRASH_AT).await;
            let crashed_at = millis(since(&world, base));
            let crashed = match crash {
                Crash::Barrier => cluster.crash_now(CRASHED),
                Crash::NoBarrier => cluster.crash_host(CRASHED),
            };
            assert!(crashed);

            world.sleep_until(base + RESTART_AT).await;
            // The downtime ends when the restart starts: a send after this point that reaches
            // the new incarnation is legitimate, however many cycles `restart` takes.
            let restart_at = millis(since(&world, base));
            let ((sender, receiver), _, _) = cluster.restart(CRASHED).await;
            let restarted = since(&world, base);
            let speaker = Speaker {
                origin: CRASHED,
                incarnation: 1,
                clone: false,
                to: To::All,
                from: restarted,
            };
            speak(
                cluster.node(CRASHED).child("speaker"),
                sender,
                speaker,
                base,
                participants,
                log.clone(),
            );
            listen(
                cluster.node(CRASHED).child("listener"),
                receiver,
                CRASHED,
                1,
                None,
                log.clone(),
            );

            world.sleep_until(base + SEND_UNTIL + link + PERIOD).await;
            let mut traffic = log.lock().clone();
            traffic.crash = crashed_at;
            traffic.restart = restart_at;
            (traffic, world.auditor().state())
        })
    }

    /// The counts the barrier control judges.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct Counts {
        /// Messages the crashed validator sent before the crash that fell due after it, read
        /// anywhere. The barrier keeps it at zero.
        in_flight_from_crashed: usize,
        /// Sends to all by the other validators during the downtime whose sender accepted the
        /// crashed validator as a recipient. The barrier keeps it at zero.
        accepted_for_crashed: usize,
        /// Messages of the retained sender clone (all sent at or after the crash) read anywhere.
        /// The barrier keeps it at zero while the validator is down, and the restart's
        /// registration after it.
        clone_read: usize,
        /// Messages the restarted validator read that were sent before its restart. The barrier
        /// keeps it at zero.
        sent_to_previous_incarnation: usize,
        /// Messages the crashed validator sent to [`LATE`] that fell due before the crash.
        delivered_sent: usize,
        /// Of those, the ones [`LATE`] read, all after the crash: equal to `delivered_sent`.
        delivered_read: usize,
        /// Sends of the crashed validator that its sender accepted before the crash and that
        /// fell due after it: the class `in_flight_from_crashed` judges. More than zero.
        crashed_sends_in_flight: usize,
        /// Sends to the crashed validator alone during the downtime that their sender accepted,
        /// so the network had to refuse them. More than zero.
        calls_while_down: usize,
        /// Sends of the retained clone during the downtime that its sender accepted, so the
        /// network had to refuse them. More than zero.
        clone_sends_while_down: usize,
        /// Messages the restarted validator read that others sent at or after its restart: the
        /// restart reconnected it inbound. More than zero.
        restarted_read: usize,
        /// Messages of the restarted validator that others read: the restart reconnected it
        /// outbound. More than zero.
        restarted_heard: usize,
        /// Sends to all by the other validators during the downtime whose sender accepted another
        /// survivor: the class `accepted_for_crashed` judges. More than zero.
        survivor_sends_while_down: usize,
    }

    fn count(traffic: &Traffic, link: Duration) -> Counts {
        let link = millis(link);
        let (crash, restart) = (traffic.crash, traffic.restart);
        let old = |origin: usize, incarnation: u32, clone: bool| {
            origin == CRASHED && incarnation == 0 && !clone
        };
        let down = |at: u64| crash <= at && at < restart;
        let reads = |keep: &dyn Fn(&Read) -> bool| traffic.read.iter().filter(|r| keep(r)).count();
        let sends = |keep: &dyn Fn(&Sent) -> bool| traffic.sent.iter().filter(|s| keep(s)).count();
        Counts {
            in_flight_from_crashed: reads(&|r| {
                old(r.origin, r.origin_incarnation, r.clone) && r.sent + link > crash
            }),
            accepted_for_crashed: sends(&|s| {
                s.origin != CRASHED
                    && s.to == To::All
                    && down(s.at)
                    && s.accepted.contains(&CRASHED)
            }),
            clone_read: reads(&|r| r.clone),
            sent_to_previous_incarnation: reads(&|r| {
                r.reader == CRASHED && r.incarnation > 0 && r.sent < restart
            }),
            delivered_sent: sends(&|s| {
                old(s.origin, s.incarnation, s.clone)
                    && s.at + link <= crash
                    && s.accepted.contains(&LATE)
            }),
            delivered_read: reads(&|r| {
                r.reader == LATE
                    && old(r.origin, r.origin_incarnation, r.clone)
                    && r.sent + link <= crash
            }),
            crashed_sends_in_flight: sends(&|s| {
                old(s.origin, s.incarnation, s.clone)
                    && s.at < crash
                    && s.at + link > crash
                    && !s.accepted.is_empty()
            }),
            calls_while_down: sends(&|s| {
                s.to == To::Crashed && down(s.at) && !s.accepted.is_empty()
            }),
            clone_sends_while_down: sends(&|s| s.clone && down(s.at) && !s.accepted.is_empty()),
            restarted_read: reads(&|r| {
                r.reader == CRASHED && r.incarnation > 0 && r.sent >= restart
            }),
            survivor_sends_while_down: sends(&|s| {
                s.origin != CRASHED
                    && s.to == To::All
                    && down(s.at)
                    && s.accepted.iter().any(|&peer| peer != CRASHED)
            }),
            restarted_heard: reads(&|r| {
                r.reader != CRASHED && r.origin == CRASHED && r.origin_incarnation > 0
            }),
        }
    }

    /// Whether, with links of `link`, a message the crashed validator sent falls due before the
    /// crash, so the run shows what the barrier keeps.
    fn delivers_before_crash(link: Duration) -> bool {
        SEND_FROM + link < CRASH_AT
    }

    /// Panics with `BARRIER blind` unless the run reached every class the control judges (with
    /// links of `link`) and the restart reconnected the validator both ways, then with
    /// `BARRIER violated` unless every count the barrier sets to zero is zero and [`LATE`] read
    /// every message the crashed validator had delivered to it before the crash. Each message
    /// names every count that failed.
    fn check_barrier(counts: &Counts, link: Duration) {
        let mut reached = vec![
            (
                "crashed_sends_in_flight",
                counts.crashed_sends_in_flight,
                "no send of the crashed validator was in flight at the crash",
            ),
            (
                "calls_while_down",
                counts.calls_while_down,
                "no send named the crashed validator alone while it was down",
            ),
            (
                "clone_sends_while_down",
                counts.clone_sends_while_down,
                "the retained sender clone sent nothing while the validator was down",
            ),
            (
                "restarted_read",
                counts.restarted_read,
                "the restarted validator read nothing sent after its restart",
            ),
            (
                "restarted_heard",
                counts.restarted_heard,
                "nobody read the restarted validator",
            ),
            (
                "survivor_sends_while_down",
                counts.survivor_sends_while_down,
                "no survivor's send to all accepted anyone while the validator was down",
            ),
        ];
        if delivers_before_crash(link) {
            reached.push((
                "delivered_sent",
                counts.delivered_sent,
                "no message of the crashed validator was due at the late reader before the crash",
            ));
        }
        let blind: Vec<String> = reached
            .iter()
            .filter(|(_, count, _)| *count == 0)
            .map(|(id, _, what)| format!("{id} ({what})"))
            .collect();
        assert!(blind.is_empty(), "BARRIER blind: {}", blind.join("; "));
        let mut violated: Vec<String> = judged(counts)
            .iter()
            .filter(|(_, count, _)| *count > 0)
            .map(|(id, count, what)| format!("{id} ({count} {what})"))
            .collect();
        if counts.delivered_read != counts.delivered_sent {
            violated.push(format!(
                "delivered_read (the late reader read {} of the {} messages delivered to it before \
                 the crash)",
                counts.delivered_read, counts.delivered_sent,
            ));
        }
        assert!(
            violated.is_empty(),
            "BARRIER violated: {}",
            violated.join("; ")
        );
    }

    /// The counts the barrier keeps at zero, each with its name and what a nonzero value means.
    const fn judged(counts: &Counts) -> [(&'static str, usize, &'static str); 4] {
        [
            (
                "in_flight_from_crashed",
                counts.in_flight_from_crashed,
                "messages the crashed validator sent before the crash were delivered after it",
            ),
            (
                "accepted_for_crashed",
                counts.accepted_for_crashed,
                "sends accepted the crashed validator as a recipient while it was down",
            ),
            (
                "clone_read",
                counts.clone_read,
                "messages of a retained sender clone were delivered",
            ),
            (
                "sent_to_previous_incarnation",
                counts.sent_to_previous_incarnation,
                "messages sent before the restart reached the restarted validator",
            ),
        ]
    }

    #[test]
    fn the_barrier_check_flags_every_count_and_every_blind_run() {
        let healthy = Counts {
            delivered_sent: 3,
            delivered_read: 3,
            crashed_sends_in_flight: 1,
            calls_while_down: 1,
            clone_sends_while_down: 1,
            restarted_read: 1,
            restarted_heard: 1,
            survivor_sends_while_down: 1,
            ..Counts::default()
        };
        check_barrier(&healthy, SHORT_LINK);
        let violated = |counts: Counts, id: &str| {
            let message = panic_message(|| check_barrier(&counts, SHORT_LINK));
            assert!(
                message.starts_with("BARRIER violated") && message.contains(&format!("{id} (")),
                "unexpected failure for {id}: {message}"
            );
        };
        violated(
            Counts {
                in_flight_from_crashed: 1,
                ..healthy
            },
            "in_flight_from_crashed",
        );
        violated(
            Counts {
                accepted_for_crashed: 1,
                ..healthy
            },
            "accepted_for_crashed",
        );
        violated(
            Counts {
                clone_read: 1,
                ..healthy
            },
            "clone_read",
        );
        violated(
            Counts {
                sent_to_previous_incarnation: 1,
                ..healthy
            },
            "sent_to_previous_incarnation",
        );
        violated(
            Counts {
                delivered_read: 2,
                ..healthy
            },
            "delivered_read",
        );
        let blind = |counts: Counts, link: Duration, id: &str| {
            let message = panic_message(|| check_barrier(&counts, link));
            assert!(
                message.starts_with("BARRIER blind") && message.contains(&format!("{id} (")),
                "unexpected failure for {id}: {message}"
            );
        };
        blind(
            Counts {
                crashed_sends_in_flight: 0,
                ..healthy
            },
            SHORT_LINK,
            "crashed_sends_in_flight",
        );
        blind(
            Counts {
                calls_while_down: 0,
                ..healthy
            },
            SHORT_LINK,
            "calls_while_down",
        );
        blind(
            Counts {
                clone_sends_while_down: 0,
                ..healthy
            },
            SHORT_LINK,
            "clone_sends_while_down",
        );
        blind(
            Counts {
                restarted_read: 0,
                ..healthy
            },
            SHORT_LINK,
            "restarted_read",
        );
        blind(
            Counts {
                restarted_heard: 0,
                ..healthy
            },
            SHORT_LINK,
            "restarted_heard",
        );
        blind(
            Counts {
                survivor_sends_while_down: 0,
                ..healthy
            },
            SHORT_LINK,
            "survivor_sends_while_down",
        );
        // Nothing delivered before the crash: blind with the short link, by design with the long.
        let undelivered = Counts {
            delivered_sent: 0,
            delivered_read: 0,
            ..healthy
        };
        blind(undelivered, SHORT_LINK, "delivered_sent");
        check_barrier(&undelivered, LONG_LINK);
    }

    #[test]
    fn the_barrier_counts_split_at_the_crash_and_the_restart() {
        const LINK: Duration = Duration::from_millis(100);
        let sent = |origin, incarnation, clone, to, at, accepted: &[usize]| Sent {
            origin,
            incarnation,
            clone,
            to,
            at,
            accepted: accepted.to_vec(),
        };
        let read = |reader, incarnation, origin, origin_incarnation, clone, sent| Read {
            reader,
            incarnation,
            origin,
            origin_incarnation,
            clone,
            sent,
        };
        let mut traffic = Traffic {
            sent: vec![
                // Due exactly at the crash: delivered, not in flight.
                sent(CRASHED, 0, false, To::All, 900, &[LATE, CALLER, 3]),
                // Due after the crash.
                sent(CRASHED, 0, false, To::All, 950, &[LATE, CALLER, 3]),
                // At the crash and at the restart: down, then up again.
                sent(CALLER, 0, false, To::Crashed, 1_000, &[CRASHED]),
                sent(CALLER, 0, false, To::All, 2_000, &[LATE, CRASHED, 3]),
                sent(CRASHED, 0, true, To::Others, 1_000, &[LATE, CALLER, 3]),
                // A survivor's send to all in the downtime that left the crashed validator out.
                sent(3, 0, false, To::All, 1_500, &[LATE, CALLER]),
            ],
            read: vec![
                read(LATE, 0, CRASHED, 0, false, 900),
                read(CRASHED, 1, CALLER, 0, false, 2_000),
                read(LATE, 0, CRASHED, 1, false, 2_000),
            ],
            crash: 1_000,
            restart: 2_000,
        };
        let expected = Counts {
            delivered_sent: 1,
            delivered_read: 1,
            crashed_sends_in_flight: 1,
            calls_while_down: 1,
            clone_sends_while_down: 1,
            restarted_read: 1,
            restarted_heard: 1,
            survivor_sends_while_down: 1,
            ..Counts::default()
        };
        assert_eq!(count(&traffic, LINK), expected);
        check_barrier(&expected, LINK);

        // One millisecond earlier on each side: the send is in the downtime and the read is of a
        // message sent before the restart.
        traffic
            .sent
            .push(sent(CALLER, 0, false, To::All, 1_999, &[CRASHED]));
        traffic.read.push(read(CRASHED, 1, CALLER, 0, false, 1_999));
        traffic.read.push(read(CALLER, 0, CRASHED, 0, false, 901));
        traffic.read.push(read(CALLER, 0, CRASHED, 0, true, 1_000));
        assert_eq!(
            count(&traffic, LINK),
            Counts {
                in_flight_from_crashed: 1,
                accepted_for_crashed: 1,
                clone_read: 1,
                sent_to_previous_incarnation: 1,
                ..expected
            }
        );
    }

    #[test]
    fn the_barrier_isolates_a_crashed_validator() {
        for link in [SHORT_LINK, LONG_LINK] {
            let (traffic, _) = barrier_run(Crash::Barrier, link, 1);
            check_barrier(&count(&traffic, link), link);
        }
    }

    #[test]
    fn a_crash_without_the_barrier_is_caught() {
        for link in [SHORT_LINK, LONG_LINK] {
            let (traffic, _) = barrier_run(Crash::NoBarrier, link, 1);
            let message = panic_message(|| check_barrier(&count(&traffic, link), link));
            // Every class the barrier keeps at zero fails without it.
            assert!(
                message.starts_with("BARRIER violated")
                    && judged(&Counts::default())
                        .iter()
                        .all(|(id, _, _)| message.contains(&format!("{id} ("))),
                "unexpected failure: {message}"
            );
        }
    }

    #[test]
    fn a_barrier_run_replays_exactly() {
        assert_eq!(
            barrier_run(Crash::Barrier, SHORT_LINK, 2),
            barrier_run(Crash::Barrier, SHORT_LINK, 2)
        );
    }

    /// The validator the hooked run holds, crashes and restarts.
    const HOOK_HELD: usize = 1;
    /// The validator that sends the hooked run's probes.
    const HOOK_PROBER: usize = 0;
    /// The pair the hooked run slows, and its class.
    const HOOK_SLOWED: (usize, usize) = (2, 3);
    const HOOK_CLASS: u8 = 3;
    /// How often the hooked run looks for the event it waits for.
    const HOOK_POLL: Duration = Duration::from_millis(1);

    /// What the hooked run observed.
    #[derive(Debug, PartialEq, Eq)]
    struct Hooked {
        /// The links the slow plan gave.
        links: Vec<slow::LinkCall>,
        /// Each probe [`HOOK_HELD`] read: its incarnation and the probe's number.
        read: Vec<(u32, u8)>,
        /// The hold changes the clogger applied.
        holds: Vec<clog::HoldCall>,
        /// The auditor state.
        state: String,
    }

    type ProbesRead = Arc<Mutex<Vec<(u32, u8)>>>;

    /// Reads the probes `receiver` gets and logs each with `incarnation`.
    fn read_probes(
        context: deterministic::Context,
        mut receiver: clog::Receiver<Key>,
        incarnation: u32,
        read: ProbesRead,
    ) {
        context.spawn(move |_| async move {
            while let Ok((_, message)) = receiver.recv().await {
                read.lock().push((incarnation, message.as_ref()[0]));
            }
        });
    }

    /// Sleeps in steps of [`HOOK_POLL`] until `done` holds; the runner's timeout bounds it.
    async fn wait_for(clock: &impl commonware_runtime::Clock, done: impl Fn() -> bool) {
        while !done() {
            clock.sleep(HOOK_POLL).await;
        }
    }

    /// A cluster whose hook attaches a slow plan ([`HOOK_SLOWED`]) and a clog plan that holds
    /// what [`HOOK_HELD`] receives until it is released, then a program driven by events, not
    /// by times: once the hold is on, probe 1 goes to [`HOOK_HELD`]'s first channel and must be
    /// held there, unread; [`HOOK_HELD`] crashes behind the barrier and restarts; probe 2 goes
    /// to the restarted channel and must be held too; the release then hands probe 2 to the
    /// restarted incarnation.
    fn hooked_run(seed: u64) -> Hooked {
        let clogs = clog::ClogPlan::new(vec![clog::Clog {
            node: HOOK_HELD as u8,
            dir: clog::Dir::Receive,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        }]);
        let mut classes = [[0u8; slow::NODES]; slow::NODES];
        classes[HOOK_SLOWED.0][HOOK_SLOWED.1] = HOOK_CLASS;
        let slowed = slow::SlowPlan::new(classes);
        clog::Clogged::new((), clogs).run(|()| {
            slow::Slowed::new((), slowed).run(|()| {
                let (read, state) = runner(seed).orchestrate(move |world| async move {
                    let (mut cluster, _, channels) = Cluster::<P>::start_with_hook(
                        world.clone(),
                        VALIDATORS,
                        plans(seed),
                        |context, participants| {
                            clog::attach(context, participants);
                            slow::attach(&slow::SIMPLEX_CLASSES);
                        },
                    )
                    .await;
                    let held = cluster.participants()[HOOK_HELD].clone();
                    let read = ProbesRead::default();
                    let mut channels: Vec<_> = channels
                        .into_iter()
                        .map(|(pair, _, _)| Some(pair))
                        .collect();
                    let (mut sender, _) = channels[HOOK_PROBER].take().expect("the prober");
                    let (_, receiver) = channels[HOOK_HELD].take().expect("the held validator");
                    read_probes(
                        cluster.node(HOOK_HELD).child("reader"),
                        receiver,
                        0,
                        read.clone(),
                    );
                    wait_for(&world, || {
                        clog::log()
                            .iter()
                            .any(|(_, node, _, receive)| *node == HOOK_HELD && *receive)
                    })
                    .await;

                    for (probe, incarnation) in [(1u8, 0u32), (2, 1)] {
                        if incarnation == 1 {
                            assert!(cluster.crash_now(HOOK_HELD));
                            let ((_, receiver), _, _) = cluster.restart(HOOK_HELD).await;
                            read_probes(
                                cluster.node(HOOK_HELD).child("reader"),
                                receiver,
                                1,
                                read.clone(),
                            );
                        }
                        sender.send(Recipients::One(held.clone()), vec![probe], false);
                        let queued = usize::from(probe);
                        wait_for(&world, || {
                            clog::held_messages() >= queued || !read.lock().is_empty()
                        })
                        .await;
                        assert!(
                            read.lock().is_empty(),
                            "probe {probe} to incarnation {incarnation} passed the hold: {:?}",
                            read.lock()
                        );
                    }

                    clog::release_all().await;
                    wait_for(&world, || !read.lock().is_empty()).await;
                    let read = read.lock().clone();
                    (read, world.auditor().state())
                });
                Hooked {
                    links: slow::log(),
                    read,
                    holds: clog::log(),
                    state,
                }
            })
        })
    }

    /// Plans attached in the hook reach the cluster: the initial links pass through the slow
    /// plan, which slows its pair alone, and the clog holds what [`HOOK_HELD`] receives on the
    /// channels of its first incarnation and on those its restart registers, until the release.
    #[test]
    fn a_hook_reaches_the_first_and_the_restarted_channels() {
        let hooked = hooked_run(3);
        let slowed = slow::SIMPLEX_CLASSES[usize::from(HOOK_CLASS)].apply(&default_link());
        for call in &hooked.links {
            let expected = if (call.sender, call.receiver) == HOOK_SLOWED {
                &slowed
            } else {
                &default_link()
            };
            assert_eq!(
                (call.latency, call.jitter),
                (expected.latency, expected.jitter),
                "{call:?}"
            );
        }
        assert!(
            hooked
                .links
                .iter()
                .any(|call| (call.sender, call.receiver) == HOOK_SLOWED),
            "the slowed pair was linked through the slow plan: {:?}",
            hooked.links
        );
        assert_eq!(hooked.read, [(1, 2)]);
    }

    #[test]
    fn a_hooked_run_replays_exactly() {
        assert_eq!(hooked_run(5), hooked_run(5));
    }

    /// The validator whose receive side the gray-failure run clogs.
    const GRAY_CLOGGED: usize = 3;

    /// What the gray-failure run observed: each probe a validator read, as the validator, its
    /// incarnation and the probe's number; the hold changes the clogger applied; and the
    /// auditor state.
    type GrayHooked = (Vec<(usize, u32, u8)>, Vec<clog::HoldCall>, String);

    /// A cluster whose hook attaches a clog plan that holds what [`GRAY_CLOGGED`] receives and a
    /// held gray failure of [`HOOK_HELD`] ([`gray_failure::attach`]), whose pair hold joins the
    /// clog's, then a program driven by events: the gray failure holds the pair from
    /// [`HOOK_PROBER`] to [`HOOK_HELD`]; probe 1 goes to [`HOOK_HELD`] and must be held;
    /// [`HOOK_HELD`] crashes behind the barrier and restarts; probe 2 goes to the restarted
    /// channel and must be held too; the gray failure heals, which hands probe 2 to the
    /// restarted incarnation while the clog still holds probe 3, sent to [`GRAY_CLOGGED`]; the
    /// release of every hold then hands probe 3 over.
    fn gray_hooked_run(seed: u64) -> GrayHooked {
        use crate::gray_failure::{
            self, Direction, GrayFailurePlan, GrayKind, Pattern, StartTrigger,
        };
        let clogs = clog::ClogPlan::new(vec![clog::Clog {
            node: GRAY_CLOGGED as u8,
            dir: clog::Dir::Receive,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        }]);
        let gray = GrayFailurePlan {
            nodes: VALIDATORS as usize,
            victim: HOOK_HELD,
            kind: GrayKind::Hold,
            direction: Direction::Inbound,
            peer_mask: 1,
            start: StartTrigger::Genesis,
            pattern: Pattern::Continuous,
        };
        type Read = Arc<Mutex<Vec<(usize, u32, u8)>>>;
        fn read_from(
            context: deterministic::Context,
            mut receiver: clog::Receiver<Key>,
            node: usize,
            incarnation: u32,
            read: Read,
        ) {
            context.spawn(move |_| async move {
                while let Ok((_, message)) = receiver.recv().await {
                    read.lock().push((node, incarnation, message.as_ref()[0]));
                }
            });
        }
        clog::Clogged::new((), clogs).run(|()| {
            gray_failure::run(gray, || {
                let (read, state) = runner(seed).orchestrate(move |world| async move {
                    let (mut cluster, _, channels) = Cluster::<P>::start_with_hook(
                        world.clone(),
                        VALIDATORS,
                        plans(seed),
                        |context, participants| {
                            clog::attach(context, participants);
                            gray_failure::attach::<Key>();
                        },
                    )
                    .await;
                    let participants = cluster.participants().to_vec();
                    let hold = gray_failure::pair_hold::<Key>().expect("a gray pair hold");
                    hold.hold_only([(
                        participants[HOOK_PROBER].clone(),
                        participants[HOOK_HELD].clone(),
                    )]);
                    let read = Read::default();
                    let mut channels: Vec<_> = channels
                        .into_iter()
                        .map(|(pair, _, _)| Some(pair))
                        .collect();
                    let (mut sender, _) = channels[HOOK_PROBER].take().expect("the prober");
                    for node in [HOOK_HELD, GRAY_CLOGGED] {
                        let (_, receiver) = channels[node].take().expect("a probed validator");
                        read_from(
                            cluster.node(node).child("reader"),
                            receiver,
                            node,
                            0,
                            read.clone(),
                        );
                    }
                    wait_for(&world, || {
                        clog::log()
                            .iter()
                            .any(|(_, node, _, receive)| *node == GRAY_CLOGGED && *receive)
                    })
                    .await;

                    for (probe, incarnation) in [(1u8, 0u32), (2, 1)] {
                        if incarnation == 1 {
                            assert!(cluster.crash_now(HOOK_HELD));
                            let ((_, receiver), _, _) = cluster.restart(HOOK_HELD).await;
                            read_from(
                                cluster.node(HOOK_HELD).child("reader"),
                                receiver,
                                HOOK_HELD,
                                1,
                                read.clone(),
                            );
                        }
                        let target = participants[HOOK_HELD].clone();
                        sender.send(Recipients::One(target), vec![probe], false);
                        let queued = usize::from(probe);
                        wait_for(&world, || {
                            clog::held_messages() >= queued || !read.lock().is_empty()
                        })
                        .await;
                        assert!(
                            read.lock().is_empty(),
                            "probe {probe} to incarnation {incarnation} passed the gray hold: {:?}",
                            read.lock()
                        );
                    }

                    let clogged = participants[GRAY_CLOGGED].clone();
                    sender.send(Recipients::One(clogged), vec![3], false);
                    wait_for(&world, || clog::held_messages() >= 3).await;
                    hold.release();
                    wait_for(&world, || !read.lock().is_empty()).await;
                    assert_eq!(*read.lock(), [(HOOK_HELD, 1, 2)], "the heal kept the clog");

                    clog::release_all().await;
                    wait_for(&world, || read.lock().len() == 2).await;
                    let read = read.lock().clone();
                    (read, world.auditor().state())
                });
                (read, clog::log(), state)
            })
        })
    }

    /// A gray failure's pair hold and a clog attached in the hook share the cluster's one hold:
    /// the pair hold holds what [`HOOK_HELD`] receives from [`HOOK_PROBER`] on the first and on
    /// the restarted channels, its heal delivers to the restarted incarnation alone and leaves
    /// the clog in force, and the release of every hold ends the clog.
    #[test]
    fn a_gray_failure_and_a_clog_share_the_hold_across_a_restart() {
        let (read, holds, _) = gray_hooked_run(3);
        assert_eq!(read, [(HOOK_HELD, 1, 2), (GRAY_CLOGGED, 0, 3)]);
        assert!(
            holds
                .iter()
                .any(|(_, node, _, receive)| *node == GRAY_CLOGGED && *receive),
            "the clog held its node: {holds:?}"
        );
    }

    #[test]
    fn a_gray_hooked_run_replays_exactly() {
        assert_eq!(gray_hooked_run(5), gray_hooked_run(5));
    }

    const PARTITION: &str = "hosts";
    const BLOB: &[u8] = b"blob";
    const SYNCED: usize = 64;
    const UNSYNCED: usize = 4096;

    const fn plan(torn: bool, mode: PartialWriteMode, retention: u8) -> TornCrash {
        TornCrash {
            torn,
            mode,
            retention,
            wait: Duration::ZERO,
        }
    }

    /// Writes a synced block and an unsynced block behind it on validators 0 and 1, crashes
    /// validator 0 under `plan`, and returns validator 0's crash image, the blob as its restarted
    /// host reads it, and whether validator 1's durable storage stayed the same.
    fn crash_image(plan: TornCrash) -> (Vec<u8>, Vec<u8>, bool) {
        runner(3).orchestrate(move |world| async move {
            let (mut cluster, _, _channels) =
                Cluster::<P>::start(world, VALIDATORS, plans(3)).await;
            cluster.arm(0, plan);
            cluster.arm(1, self::plan(true, PartialWriteMode::Subset, 100));
            for (index, synced, unsynced) in [(0, 0xaa, 0xbb), (1, 0xcc, 0xdd)] {
                let (blob, _) = cluster
                    .node(index)
                    .open(PARTITION, BLOB)
                    .await
                    .expect("open the blob");
                blob.write_at(0, vec![synced; SYNCED], WriteOptions::default())
                    .await
                    .expect("write the synced block");
                blob.sync().await.expect("sync the synced block");
                blob.write_at(
                    SYNCED as u64,
                    vec![unsynced; UNSYNCED],
                    WriteOptions::default(),
                )
                .await
                .expect("write the unsynced block");
            }
            let other = cluster.storage_audit(1);
            assert!(cluster.crash_now(0));
            let image = cluster
                .image(0, PARTITION, BLOB)
                .expect("the crash image holds the blob");
            let untouched = cluster.storage_audit(1) == other;
            cluster.restart(0).await;
            let (blob, len) = cluster
                .node(0)
                .open(PARTITION, BLOB)
                .await
                .expect("reopen the blob");
            let read = blob
                .read_at(
                    0,
                    usize::try_from(len).expect("a small blob"),
                    ReadOptions::default(),
                )
                .await
                .expect("read the blob")
                .coalesce();
            let read: &[u8] = read.as_ref();
            (image, read.to_vec(), untouched)
        })
    }

    #[test]
    fn a_crash_keeps_what_the_hosts_plan_allows_and_nothing_else() {
        let plans = [
            plan(false, PartialWriteMode::Subset, 0),
            plan(true, PartialWriteMode::Prefix, 100),
            plan(true, PartialWriteMode::Subset, 100),
            plan(true, PartialWriteMode::Prefix, 50),
            plan(true, PartialWriteMode::Subset, 50),
        ];
        for plan in plans {
            let (image, read, untouched) = crash_image(plan);
            assert!(
                untouched,
                "a crash of validator 0 changed validator 1's storage"
            );
            assert_eq!(image, read, "the restarted host reads the crash image");
            assert_eq!(
                &image[..SYNCED],
                &[0xaa; SYNCED][..],
                "the synced block survives"
            );
            let tail = &image[SYNCED..];
            assert!(tail.len() <= UNSYNCED, "no byte past the unsynced write");
            assert!(
                tail.iter().all(|byte| *byte == 0xbb || *byte == 0),
                "every byte past the synced block is the unsynced write's or new"
            );
            match (plan.torn, plan.retention, plan.mode) {
                (false, _, _) => assert!(tail.is_empty(), "a clean crash keeps no unsynced byte"),
                (true, 100, _) => assert_eq!(tail, &[0xbb; UNSYNCED][..], "a whole crash"),
                (true, _, PartialWriteMode::Prefix) => {
                    assert!(tail.iter().all(|byte| *byte == 0xbb), "a prefix crash")
                }
                (true, _, PartialWriteMode::Subset) => {}
            }
        }
    }

    #[test]
    fn a_restart_arms_the_next_plan() {
        runner(4).orchestrate(|world| async move {
            let (mut cluster, _, _channels) =
                Cluster::<P>::start(world, VALIDATORS, plans(4)).await;
            for index in 0..cluster.participants().len() {
                assert_eq!(
                    cluster.node(index).storage().config().write_rate,
                    cluster.plan(index).fault_config().write_rate
                );
            }
            let armed = TornCrash {
                wait: Duration::from_secs(3_600),
                ..plan(true, PartialWriteMode::Prefix, 37)
            };
            cluster.arm(1, armed);
            cluster.restart(1).await;
            assert_eq!(cluster.incarnation(1), 1);
            assert_ne!(cluster.plan(1), armed, "a restart draws a new plan");
            assert_eq!(
                cluster.node(1).storage().config().write_rate,
                cluster.plan(1).fault_config().write_rate,
                "a restart arms the new plan"
            );
        });
    }

    /// A visit to a crashed validator's storage restarts its host under the
    /// clean visit plan with no peer set, so the network reaches nothing
    /// through the validator; the crash that ends the visit keeps what the
    /// visit synced and drops the rest; the visit draws no plan and leaves the
    /// incarnation as it was, and the validator's next restart draws its plan.
    #[test]
    fn a_storage_visit_keeps_the_validator_unreachable_and_down() {
        runner(5).orchestrate(|world| async move {
            let (mut cluster, _, _channels) =
                Cluster::<P>::start(world, VALIDATORS, plans(5)).await;
            assert!(cluster.crash_now(1));
            let (blob, _) = cluster
                .open_storage(1)
                .open(PARTITION, BLOB)
                .await
                .expect("open the blob");
            blob.write_at(0, vec![0xaa; SYNCED], WriteOptions::default())
                .await
                .expect("write the synced block");
            blob.sync().await.expect("sync the synced block");
            blob.write_at(SYNCED as u64, vec![0xbb; UNSYNCED], WriteOptions::default())
                .await
                .expect("write the unsynced block");
            assert_eq!(cluster.plan(1), VISIT_PLAN);
            let validator = cluster.participants()[1].clone();
            let tracked = cluster
                .oracle()
                .control(validator)
                .manager()
                .peer_set(0)
                .await;
            assert!(tracked.is_none(), "a visited validator tracks no peer set");
            assert!(cluster.close_storage(1));
            assert!(!cluster.is_up(1));
            assert!(!cluster.close_storage(1), "the visit is over");
            assert_eq!(
                cluster.image(1, PARTITION, BLOB),
                Some(vec![0xaa; SYNCED]),
                "the visit keeps what it synced and nothing else"
            );
            assert_eq!(cluster.incarnation(1), 0);
            cluster.restart(1).await;
            assert_eq!(cluster.incarnation(1), 1);
            assert_ne!(cluster.plan(1), VISIT_PLAN, "a restart draws its plan");
        });
    }

    type MockReporter = reporter::Reporter<
        deterministic::Context,
        <P as Simplex>::Scheme,
        <P as Simplex>::Elector,
        Sha256Digest,
    >;

    /// The own votes of `me` and every certificate `reporter` recorded, for
    /// [`check_reported_durable`].
    fn reported(me: &Key, reporter: &MockReporter) -> ReportedArtifacts<Sha256Digest> {
        let mut reported = ReportedArtifacts::default();
        for (view, payloads) in reporter.notarizes.lock().iter() {
            for (payload, signers) in payloads {
                if signers.contains(me) {
                    reported.notarizes.insert((*view, *payload));
                }
            }
        }
        for (view, signers) in reporter.nullifies.lock().iter() {
            if signers.contains(me) {
                reported.nullifies.insert(*view);
            }
        }
        for (view, payloads) in reporter.finalizes.lock().iter() {
            for (payload, signers) in payloads {
                if signers.contains(me) {
                    reported.finalizes.insert((*view, *payload));
                }
            }
        }
        for (view, certificate) in reporter.notarizations.lock().iter() {
            reported
                .notarizations
                .insert((*view, certificate.proposal.payload));
        }
        reported
            .nullifications
            .extend(reporter.nullifications.lock().keys().copied());
        reported
            .certifications
            .extend(reporter.certifications.lock().keys().copied());
        for (view, (certificate, _)) in reporter.finalizations.lock().iter() {
            reported
                .finalizations
                .insert((*view, certificate.proposal.payload));
        }
        reported
    }

    const RUN_STEP: Duration = Duration::from_secs(5);
    const DOWNTIME: Duration = Duration::from_secs(1);
    const LEADER_TIMEOUT: Duration = Duration::from_secs(1);
    const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
    /// Crash and restart cycles of the smoke: the second judges the journal against the first
    /// read and repeats the reset, the registrations, the re-track and the plan draw.
    const CYCLES: usize = 2;

    /// Four Simplex validators, each on its host, with suspended syncs: [`CYCLES`] times,
    /// validator [`CRASHED`] crashes under its drawn plan and restarts; its voter journal is read
    /// on the restarted host, judged against the votes and certificates it reported and, from the
    /// second restart on, against the previous read, before the engine starts again on the new
    /// channels. Every validator's current view is then read from the joined metrics. Returns
    /// the auditor state.
    fn validator_run(seed: u64) -> String {
        let _syncs = yielding_sync::scope(SYNC_SUSPEND_TURNS);
        runner(seed).orchestrate(move |world| async move {
            let (mut cluster, schemes, channels) =
                Cluster::<P>::start(world.clone(), VALIDATORS, plans(seed)).await;
            let participants = cluster.participants().to_vec();
            let relay = Arc::new(relay::Relay::new());
            let term = TermLength::new(NZU32!(1));
            let build =
                |cluster: &Cluster<P>,
                 index: usize,
                 scheme: <P as Simplex>::Scheme,
                 reporter,
                 (pending, recovered, resolver): NetworkChannels<Key>| {
                    let validator = participants[index].clone();
                    build_validator_with_reporter::<P, _, _, _, _, _, _, _, _>(
                        Some(reporter),
                        cluster
                            .node(index)
                            .child("validator")
                            .with_attribute("public_key", &validator),
                        cluster.oracle(),
                        &participants,
                        scheme,
                        validator.clone(),
                        P::elector(term, ViewDelta::zero()),
                        relay.clone(),
                        LEADER_TIMEOUT,
                        CERTIFICATION_TIMEOUT,
                        DEFAULT_MAILBOX_SIZE,
                        ForwardPolicy::Disabled,
                        validator.to_string(),
                        pending,
                        recovered,
                        resolver,
                        CertifyChoice::Always,
                        Handoff::Wait,
                        ReporterWiring::Solo,
                    )
                };
            let mut managed = Vec::new();
            for (index, (scheme, channels)) in schemes.into_iter().zip(channels).enumerate() {
                let reporter = reporter::Reporter::new(
                    cluster
                        .harness()
                        .child("reporter")
                        .with_attribute("public_key", &participants[index]),
                    reporter::Config {
                        participants: participants
                            .as_slice()
                            .try_into()
                            .expect("public keys are unique"),
                        scheme: scheme.clone(),
                        elector: P::elector(term, ViewDelta::zero()),
                    },
                );
                managed.push(build(&cluster, index, scheme, reporter, channels));
            }

            for _ in 0..CYCLES {
                world.sleep(RUN_STEP).await;
                assert!(cluster.crash(CRASHED).await);
                let crashed = &mut managed[CRASHED];
                for handle in [crashed.take_engine_handle(), crashed.take_app_handle()]
                    .into_iter()
                    .flatten()
                {
                    // The crash aborted the task, so its handle resolves at once.
                    let _ = handle.await;
                }
                crashed.mark_crashed();
                world.sleep(DOWNTIME).await;
                let channels = cluster.restart(CRASHED).await;
                let crashed = &mut managed[CRASHED];
                let journaled = cluster
                    .journaled_votes(
                        CRASHED,
                        crashed.scheme(),
                        crashed.partition(),
                        u64::from(crashed.generation()),
                    )
                    .await;
                crashed.advance_journal_frontier(&journaled);
                check_reported_durable(
                    &participants[CRASHED],
                    &reported(&participants[CRASHED], &crashed.reporter()),
                    &journaled,
                );
                let rebuilt = build(
                    &cluster,
                    CRASHED,
                    crashed.scheme().clone(),
                    crashed.reporter(),
                    channels,
                );
                crashed.adopt(rebuilt);
            }

            world.sleep(RUN_STEP).await;
            let metrics = cluster.metrics();
            for validator in &participants {
                state_bounds::gauge(&metrics, CURRENT_VIEW, &Node::public_key(validator));
            }
            world.auditor().state()
        })
    }

    #[test]
    fn validators_crash_and_restart_on_their_hosts() {
        validator_run(5);
    }

    #[test]
    fn a_validator_restart_replays_exactly() {
        assert_eq!(validator_run(6), validator_run(6));
    }
}
