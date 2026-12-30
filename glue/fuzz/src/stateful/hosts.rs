//! One simulated machine per node of the restart cluster.
//!
//! [`Hosts`] lays a restart run out over the hosts of
//! [`deterministic::Runner::orchestrate`]. The simulated network and the
//! driver's tasks run on the simulator host ([`SIMULATOR`]), which never
//! crashes; node `i`'s engine runs on a host of its own ([`node_ip`]). A node's host owns every task the engine started, its
//! storage and its metrics, so a crash stops every task of the node at once and
//! the runtime settles the node's storage as at a crash of a whole runtime,
//! while the other nodes keep running. On the committee target the Disrupter
//! of each Byzantine identity runs on that identity's host, which never
//! crashes.
//!
//! # The crash barrier
//!
//! `Host::crash` does not reach the simulated network, which runs on the
//! simulator host: the network keeps the node's registrations, its peer sets and
//! its traffic in flight. [`Hosts::crash_now`] therefore crashes the host and, in
//! the same step with no `.await` between, resets the node's peer sets in the
//! network (`Control::reset_peer_sets`), which discards the traffic in flight to
//! and from it. The node then tracks no peer set, so nothing reaches it and
//! nothing leaves in its name until it restarts. A restarted engine registers
//! its channels again, which replaces their mailboxes and revokes every sender
//! of the previous incarnation, and only then tracks the validators again
//! through its own manager ([`Hosts::track`]): a network-wide track would also
//! reach a node that is down and undo its barrier.
//!
//! # Torn plans
//!
//! Each node host has a [`TornCrash`] plan armed on its storage, drawn from the
//! input's tape (each byte XOR [`HOST_PLAN_TAG`]) when the host starts and again
//! at every restart ([`draw_plan`]): a write takes its fault policy when it is
//! issued, and `Host::restart` keeps the previous incarnation's fault config. At
//! the crash the runtime keeps every synced byte, and of each unsynced write a
//! clean plan keeps nothing, a whole plan keeps everything, and a torn plan keeps
//! the subset the runtime draws at the plan's retention
//! ([`PartialWriteMode::Subset`]). No other host's storage changes.
//!
//! The layer follows the consensus fuzzers' host layer and is kept here, so this
//! crate does not depend on them.

use super::{
    MAX_IDENTITIES, PublicKey,
    tags::{self, HOST_PLAN_TAG},
    torn_crash::{CLEAN_CRASH_ODDS, TornCrash},
};
use commonware_p2p::{Manager as _, Provider as _, simulated::Oracle};
use commonware_runtime::{
    Metrics as _,
    deterministic::{self, Host, PartialWriteMode, World},
};
use commonware_utils::{FuzzRng, ordered::Set, sync::Mutex};
use rand::{Rng, RngExt as _};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

/// The prefix of the failure of a rejoin at which the node already tracked a
/// peer set: its crash barrier did not hold.
pub(super) const BARRIER_BROKEN: &str = "hosts: crash barrier broken";

/// The address of the simulator host, which runs the simulated network and the
/// driver.
pub(super) const SIMULATOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

/// One in this many drawn plans keeps every unsynced write whole, as a reopen
/// that flushes the dropped open's writes does. With [`CLEAN_CRASH_ODDS`] the
/// rest are torn.
const WHOLE_CRASH_ODDS: u8 = 4;

/// The address of node `index`'s host.
///
/// # Panics
///
/// Panics when `index` is not a node of the largest cluster
/// ([`MAX_IDENTITIES`]).
pub(super) fn node_ip(index: usize) -> IpAddr {
    assert!(
        index < MAX_IDENTITIES as usize,
        "hosts: node {index} has no host address"
    );
    let host = u8::try_from(index + 1).expect("a node index fits a byte");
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

/// The class of draw `draw` in `0..CLASS_DRAWS`: clean for 1 in
/// [`CLEAN_CRASH_ODDS`] draws, whole for 1 in [`WHOLE_CRASH_ODDS`], torn for
/// the rest.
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

/// Draws the plan of a node host's next crash: clean (retention 0), whole
/// (retention 100) or torn (retention 0 to 100) as [`class`] maps the draw, in
/// [`PartialWriteMode::Subset`], with a wait before the crash of 0 to `turns`
/// milliseconds, which at one millisecond per executor turn lands the crash at
/// a drawn point of a sync suspended for `turns` turns.
///
/// [`TornCrash::draw`] keeps its own odds for the drivers that crash a whole
/// runtime.
pub(super) fn draw_plan(rng: &mut impl Rng, turns: u32) -> TornCrash {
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

/// Joins the encoded metrics of several hosts into one text, one host after
/// another, for the line-scanning checks. It is not one valid OpenMetrics
/// exposition: each host's text keeps its own family lines and its own
/// `# EOF`. A metric labelled per node appears once, on its host; a metric
/// every host registers under the same name and labels, such as the runtime's
/// own, appears once per host.
pub(super) fn join_metrics(encodings: impl IntoIterator<Item = String>) -> String {
    let mut joined = String::new();
    for encoding in encodings {
        joined.push_str(&encoding);
        if !joined.is_empty() && !joined.ends_with('\n') {
            joined.push('\n');
        }
    }
    joined
}

/// A node's host and its current incarnation.
struct Machine {
    host: Host,
    /// Whether the host runs.
    up: bool,
    /// The plan of the host's next crash, armed on its storage.
    plan: TornCrash,
}

/// What the clones of a [`Hosts`] share.
struct State {
    oracle: Oracle<PublicKey, deterministic::Context>,
    participants: Arc<[PublicKey]>,
    machines: Vec<Machine>,
    plans: FuzzRng,
}

/// The hosts of a restart run's nodes, one per participant (see the [module
/// documentation](self)). Clones share the hosts.
#[derive(Clone)]
pub(super) struct Hosts(Arc<Mutex<State>>);

impl Hosts {
    /// Starts a host for each of `participants` in `world`, each with its
    /// first plan drawn from the stream of `tape` under [`HOST_PLAN_TAG`] and
    /// armed. `oracle` is the network the participants' engines join.
    pub(super) fn start(
        world: &World,
        oracle: Oracle<PublicKey, deterministic::Context>,
        participants: Arc<[PublicKey]>,
        tape: &[u8],
    ) -> Self {
        let mut plans = tags::tagged(tape, HOST_PLAN_TAG);
        let machines = (0..participants.len())
            .map(|index| {
                let host = world.host(node_ip(index));
                let plan = next_plan(&mut plans);
                plan.arm(&host.context());
                Machine {
                    host,
                    up: true,
                    plan,
                }
            })
            .collect();
        Self(Arc::new(Mutex::new(State {
            oracle,
            participants,
            machines,
            plans,
        })))
    }

    /// A root context of node `index`'s running incarnation.
    ///
    /// # Panics
    ///
    /// Panics while the host is down.
    pub(super) fn node(&self, index: usize) -> deterministic::Context {
        let state = self.0.lock();
        let machine = &state.machines[index];
        assert!(machine.up, "hosts: node {index} is down");
        machine.host.context()
    }

    /// The plan of node `index`'s next crash.
    pub(super) fn plan(&self, index: usize) -> TornCrash {
        self.0.lock().machines[index].plan
    }

    /// Crashes node `index`'s host at once behind the crash barrier:
    /// `Host::crash` stops every task of the host and settles its storage under
    /// its armed plan, and in the same step the network resets the node's peer
    /// sets, so the traffic in flight to and from it is discarded and nothing
    /// reaches it until [`Self::track`].
    ///
    /// Call it from the orchestration future or from a task on the simulator
    /// host.
    ///
    /// # Panics
    ///
    /// Panics while the host is down.
    pub(super) fn crash_now(&self, index: usize) {
        let (host, control) = {
            let mut state = self.0.lock();
            let control = state.oracle.control(state.participants[index].clone());
            let machine = &mut state.machines[index];
            assert!(machine.up, "hosts: node {index} crashed while down");
            machine.up = false;
            (machine.host.clone(), control)
        };
        // The crash drops the host's tasks, so it runs with no lock held.
        host.crash();
        #[cfg(test)]
        if seams::UNGUARDED.get() {
            return;
        }
        control.reset_peer_sets();
    }

    /// Restarts node `index`'s crashed host on the storage its crash settled,
    /// with the next plan drawn and armed, and returns the host's new root
    /// context. The node tracks no peer set until [`Self::track`].
    ///
    /// # Panics
    ///
    /// Panics while the host runs.
    pub(super) fn restart(&self, index: usize) -> deterministic::Context {
        let mut state = self.0.lock();
        let State {
            machines, plans, ..
        } = &mut *state;
        let machine = &mut machines[index];
        assert!(!machine.up, "hosts: node {index} restarted while running");
        let context = machine.host.restart();
        machine.up = true;
        machine.plan = next_plan(plans);
        machine.plan.arm(&context);
        context
    }

    /// Tracks the validators' peer set again through node `index`'s own
    /// manager, once its restarted engine has registered every channel, which
    /// revokes every sender of the previous incarnation.
    ///
    /// # Panics
    ///
    /// Panics when the node tracked a peer set before (its crash barrier did
    /// not hold), when the network has stopped, or when the node does not
    /// track the validators afterwards.
    pub(super) async fn track(&self, index: usize) {
        let (peers, mut manager) = {
            let state = self.0.lock();
            let peers = Set::from_iter_dedup(state.participants.iter().cloned());
            let manager = state
                .oracle
                .control(state.participants[index].clone())
                .manager();
            (peers, manager)
        };
        assert!(
            manager.peer_set(0).await.is_none(),
            "{BARRIER_BROKEN}: node {index} tracked a peer set before its restart tracked one"
        );
        assert!(
            manager.track(0, peers.clone()).accepted(),
            "hosts: the network stopped before node {index} restarted"
        );
        // The network handles commands in order, so the read sees the track above.
        let tracked = manager.peer_set(0).await;
        assert!(
            tracked.is_some_and(|tracked| tracked.primary == peers),
            "hosts: node {index} does not track the validators after its restart"
        );
    }

    /// The encoded metrics of `simulator` and of every running node host,
    /// joined ([`join_metrics`]). A crashed host contributes nothing: its
    /// registry is gone, and its restart starts an empty one.
    pub(super) fn metrics(&self, simulator: &deterministic::Context) -> String {
        let running: Vec<deterministic::Context> = self
            .0
            .lock()
            .machines
            .iter()
            .filter(|machine| machine.up)
            .map(|machine| machine.host.context())
            .collect();
        join_metrics(
            std::iter::once(simulator)
                .chain(&running)
                .map(|context| context.encode()),
        )
    }

    /// Node `index`'s host.
    #[cfg(test)]
    pub(super) fn host(&self, index: usize) -> Host {
        self.0.lock().machines[index].host.clone()
    }
}

/// The next plan of a node host from `plans` ([`draw_plan`]), with the turns a
/// sync waits in force, or the plan a test forces.
fn next_plan(plans: &mut FuzzRng) -> TornCrash {
    #[cfg(test)]
    if let Some(plan) = seams::FORCED.get() {
        return plan;
    }
    draw_plan(plans, super::yielding_sync::turns())
}

/// Test seams: the plan every node host draws, and a crash with no barrier.
#[cfg(test)]
pub(super) mod seams {
    use super::TornCrash;
    use std::cell::Cell;

    thread_local! {
        pub(super) static FORCED: Cell<Option<TornCrash>> = const { Cell::new(None) };
        pub(super) static UNGUARDED: Cell<bool> = const { Cell::new(false) };
    }

    /// Restores the barrier setting in force before it when dropped, also on
    /// unwind.
    pub(crate) struct Unguarded(bool);

    impl Drop for Unguarded {
        fn drop(&mut self) {
            UNGUARDED.set(self.0);
        }
    }

    /// Makes every host crash on this thread skip the reset of its node's
    /// peer sets until the returned guard drops.
    pub(crate) fn skip_barrier() -> Unguarded {
        Unguarded(UNGUARDED.replace(true))
    }

    /// Restores the plan forced before it, or drawn plans, when dropped, also
    /// on unwind.
    pub(crate) struct Forced(Option<TornCrash>);

    impl Drop for Forced {
        fn drop(&mut self) {
            FORCED.set(self.0);
        }
    }

    /// Makes every plan a node host on this thread draws `plan` until the
    /// returned guard drops.
    pub(crate) fn force_plan(plan: TornCrash) -> Forced {
        Forced(FORCED.replace(Some(plan)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{NUM_IDENTITIES, runner, yielding_sync::SYNC_SUSPEND_TURNS};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{Blob as _, Clock as _, ReadOptions, Storage as _, WriteOptions};

    #[test]
    fn node_hosts_have_distinct_addresses_apart_from_the_simulator() {
        let mut addresses: Vec<IpAddr> = (0..MAX_IDENTITIES as usize).map(node_ip).collect();
        addresses.push(SIMULATOR);
        addresses.sort();
        addresses.dedup();
        assert_eq!(addresses.len(), MAX_IDENTITIES as usize + 1);
        assert!(std::panic::catch_unwind(|| node_ip(MAX_IDENTITIES as usize)).is_err());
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
    fn joined_metrics_keep_each_hosts_lines() {
        let joined = join_metrics([
            "a{index=\"0\"} 3\n# EOF\n".to_string(),
            String::new(),
            "b{index=\"1\"} 5".to_string(),
            "c{index=\"2\"} 7\n".to_string(),
        ]);
        assert_eq!(
            joined,
            "a{index=\"0\"} 3\n# EOF\nb{index=\"1\"} 5\nc{index=\"2\"} 7\n"
        );
    }

    const PARTITION: &str = "hosts";
    const SYNCED: usize = 64;
    const UNSYNCED: usize = 1024;

    /// The cluster's network on the simulator host of `world` and the hosts
    /// of its nodes, with the plans `tape` draws or the test forces.
    async fn cluster(world: &World, tape: &[u8]) -> (deterministic::Context, Hosts) {
        let clock = world.host(SIMULATOR).context();
        let participants: Arc<[PublicKey]> = (0..u64::from(NUM_IDENTITIES))
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect();
        let oracle = runner::network(&clock, &participants).await;
        let hosts = Hosts::start(world, oracle, participants, tape);
        (clock, hosts)
    }

    /// Writes a synced block and an unsynced one behind it on node 0 and a
    /// synced block on node 1, crashes node 0 under `plan`, and returns the
    /// blob node 0 reads after its restart and whether node 1's storage kept
    /// its digest.
    fn crash_image(plan: TornCrash) -> (Vec<u8>, bool) {
        let _forced = seams::force_plan(plan);
        deterministic::Runner::seeded(7).orchestrate(|world| async move {
            let (clock, hosts) = cluster(&world, &[]).await;
            for (index, fill) in [(0usize, 0xaa_u8), (1, 0xcc)] {
                let (blob, _) = hosts
                    .node(index)
                    .open(PARTITION, b"blob")
                    .await
                    .expect("open the blob");
                blob.write_at(0, vec![fill; SYNCED], WriteOptions::default())
                    .await
                    .expect("write the synced block");
                blob.sync().await.expect("sync the synced block");
                if index == 0 {
                    blob.write_at(SYNCED as u64, vec![0xbb; UNSYNCED], WriteOptions::default())
                        .await
                        .expect("write the unsynced block");
                }
            }
            let untouched = hosts.host(1).storage_audit();
            hosts.crash_now(0);
            clock.sleep(Duration::from_millis(10)).await;
            let (blob, len) = hosts
                .restart(0)
                .open(PARTITION, b"blob")
                .await
                .expect("reopen the blob");
            let image = blob
                .read_at(0, len as usize, ReadOptions::default())
                .await
                .expect("read the recovered blob")
                .coalesce()
                .as_ref()
                .to_vec();
            (image, untouched == hosts.host(1).storage_audit())
        })
    }

    fn plan(torn: bool, retention: u8) -> TornCrash {
        TornCrash {
            torn,
            mode: PartialWriteMode::Subset,
            retention,
            wait: Duration::ZERO,
        }
    }

    /// A crash keeps every synced byte of the crashed node, of its unsynced
    /// write nothing under a clean plan, everything under a whole plan and a
    /// scattered part under a torn one, and leaves another node's storage as
    /// it was.
    #[test]
    fn a_host_crash_keeps_what_its_plan_allows_and_nothing_else() {
        for plan in [plan(false, 0), plan(true, 100), plan(true, 50)] {
            let (image, untouched) = crash_image(plan);
            assert!(untouched, "a crash of node 0 changed node 1's storage");
            assert_eq!(&image[..SYNCED], &[0xaa; SYNCED][..], "the synced block");
            let tail = &image[SYNCED..];
            assert!(tail.len() <= UNSYNCED, "no byte past the unsynced write");
            assert!(
                tail.iter().all(|byte| *byte == 0xbb || *byte == 0),
                "every byte past the synced block is the unsynced write's or new"
            );
            let kept: Vec<bool> = (0..UNSYNCED)
                .map(|offset| tail.get(offset) == Some(&0xbb))
                .collect();
            let count = kept.iter().filter(|kept| **kept).count();
            match (plan.torn, plan.retention) {
                (false, _) => assert!(tail.is_empty(), "a clean crash keeps no unsynced byte"),
                (true, 100) => assert_eq!(count, UNSYNCED, "a whole crash keeps every byte"),
                _ => {
                    assert!(
                        count > 0 && count < UNSYNCED,
                        "a torn crash keeps some unsynced bytes but not all ({count})"
                    );
                    let first_lost = kept.iter().position(|kept| !*kept).expect("a byte is lost");
                    assert!(
                        kept[first_lost..].iter().any(|kept| *kept),
                        "a torn crash keeps a byte after a lost one"
                    );
                }
            }
        }
    }

    /// A restart arms the plan of the host's next crash: a host started under
    /// a clean plan, which arms no write fault, carries the write fault of the
    /// whole plan its restart takes.
    #[test]
    fn a_restart_arms_the_next_plan() {
        let (clean, whole) = (plan(false, 0), plan(true, 100));
        deterministic::Runner::seeded(4).orchestrate(|world| async move {
            let forced = seams::force_plan(clean);
            let (_clock, hosts) = cluster(&world, &[]).await;
            let armed = |index: usize| hosts.node(index).storage().config().write_rate;
            assert_eq!(armed(1), None, "a clean plan arms no write fault");
            drop(forced);
            let _forced = seams::force_plan(whole);
            hosts.crash_now(1);
            hosts.restart(1);
            assert_eq!(hosts.plan(1), whole);
            assert!(armed(1).is_some(), "the restart armed the whole plan");
            assert_eq!(armed(1), whole.fault_config().write_rate);
        });
    }

    /// The hosts take their plans from the stream the tape draws under
    /// [`HOST_PLAN_TAG`], one per start and per restart in order, and each
    /// restart arms the plan it takes.
    #[test]
    fn restarts_take_the_next_plans_of_the_stream() {
        const RESTARTS: usize = 4;
        let nodes = NUM_IDENTITIES as usize;
        let tape: Vec<u8> = (0..64u8).map(|byte| byte.wrapping_mul(37)).collect();
        let mut stream = tags::tagged(&tape, HOST_PLAN_TAG);
        let expected: Vec<TornCrash> = (0..nodes + RESTARTS)
            .map(|_| draw_plan(&mut stream, 0))
            .collect();
        deterministic::Runner::seeded(6).orchestrate(|world| async move {
            let (_clock, hosts) = cluster(&world, &tape).await;
            let armed = |index: usize| hosts.node(index).storage().config().write_rate;
            for (index, plan) in expected[..nodes].iter().enumerate() {
                assert_eq!(hosts.plan(index), *plan);
                assert_eq!(armed(index), plan.fault_config().write_rate);
            }
            for plan in &expected[nodes..] {
                hosts.crash_now(1);
                hosts.restart(1);
                assert_eq!(hosts.plan(1), *plan);
                assert_eq!(armed(1), plan.fault_config().write_rate);
            }
        });
    }

    /// A crashed node tracks no peer set while it is down or restarted, and
    /// [`Hosts::track`] restores the validators' set; a survivor keeps its
    /// own throughout.
    #[test]
    fn a_crashed_node_tracks_nothing_until_its_restart_tracks() {
        deterministic::Runner::seeded(3).orchestrate(|world| async move {
            let (clock, hosts) = cluster(&world, &[]).await;
            let (mut victim, mut survivor) = {
                let state = hosts.0.lock();
                let manager = |index: usize| {
                    state
                        .oracle
                        .control(state.participants[index].clone())
                        .manager()
                };
                (manager(2), manager(0))
            };
            assert!(victim.peer_set(0).await.is_some(), "tracked from the start");
            hosts.crash_now(2);
            clock.sleep(Duration::from_millis(500)).await;
            assert!(
                victim.peer_set(0).await.is_none(),
                "down, the node tracks nothing"
            );
            assert!(
                survivor.peer_set(0).await.is_some(),
                "a survivor keeps its set"
            );
            hosts.restart(2);
            assert!(
                victim.peer_set(0).await.is_none(),
                "restarted, not yet tracked"
            );
            hosts.track(2).await;
            assert!(victim.peer_set(0).await.is_some(), "tracked again");
        });
    }

    /// The rejoin of a node whose peer sets no crash barrier reset fails the
    /// barrier check.
    #[test]
    fn a_rejoin_without_the_barrier_is_caught() {
        let message = runner::failure(|| {
            deterministic::Runner::seeded(5).orchestrate(|world| async move {
                let (_clock, hosts) = cluster(&world, &[]).await;
                hosts.track(3).await;
            })
        });
        assert!(
            message.starts_with(BARRIER_BROKEN),
            "unexpected failure: {message}"
        );
    }
}
