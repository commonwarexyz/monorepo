//! End-to-end run of the upgrade on the deterministic runtime, over real lookup networking.

use crate::{
    config::{Era, Plan, TRACKED_PEER_SETS},
    handshake::{Connection, Connections},
    keys::{Keys, Network, Suite},
    types::PublicKey,
    validator::{self, Started},
};
use commonware_consensus::{
    Epochable as _,
    simplex::scheme::either,
    types::{Epoch, Epocher as _, Height},
};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_runtime::{Clock as _, Handle, Runner as _, Supervisor as _, deterministic};
use commonware_stream::{
    cups,
    sake::{self, multi},
};
use commonware_utils::NZU64;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

/// Plan of the test network: epochs of five heights, upgraded at epoch 2.
///
/// ```text
///   epoch      0        1        2          3          4          5          6 ..
///   heights    0..=4    5..=9    10..=14    15..=19    20..=24    25..=29    30..
///   era        classical         post-quantum
/// ```
const PLAN: Plan = Plan {
    epoch_length: NZU64!(5),
    upgrade_epoch: Epoch::new(2),
};

/// Number of validators. They take positions zero to three.
const VALIDATORS: u64 = 4;

/// Position of the validator that stops before the upgrade, restarts after it, and later
/// restarts once more.
const RESTARTED: u64 = 3;

/// Position of the node that joins after the upgrade and does not vote.
const OBSERVER: u64 = 4;

/// Epoch the validators that keep running reach before a node rejoins. A node tracks
/// [TRACKED_PEER_SETS] peer sets and registers one per epoch from the upgrade on. In this epoch
/// they are the sets of the upgrade epoch to this one, none of which names a classical suite, so
/// a node that is behind is reached only under the post-quantum one.
const REJOIN_EPOCH: u64 = PLAN.upgrade_epoch.get() + TRACKED_PEER_SETS.get() as u64 - 1;

/// Returns the address of the node at position `index` in its `run`.
///
/// The deterministic network never frees a bound port, so a node that restarts needs a new
/// one.
fn address(index: u64, run: u64) -> SocketAddr {
    let port = 9_000 + 100 * u16::try_from(run).unwrap() + u16::try_from(index).unwrap();
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Returns the first height of `epoch`.
fn first(epoch: u64) -> u64 {
    PLAN.epocher().first(Epoch::new(epoch)).unwrap().get()
}

/// Returns the last height of `epoch`.
fn last(epoch: u64) -> u64 {
    PLAN.epocher().last(Epoch::new(epoch)).unwrap().get()
}

/// The nodes of one test network and what they share.
struct World {
    context: deterministic::Context,
    network: Network,
    connections: Connections,
    nodes: Vec<Option<(Handle<()>, Started)>>,
}

impl World {
    /// Returns a network of [VALIDATORS] validators and one observer, with no node running.
    ///
    /// Peers dial the validator that restarts at the address of its second run. In its other
    /// runs no peer reaches it, and it connects by dialing them.
    fn new(context: deterministic::Context) -> Self {
        let network = Network::from_seeds(PLAN, VALIDATORS, 1, |index| {
            address(index, u64::from(index == RESTARTED))
        });
        Self {
            context,
            network,
            connections: Connections::default(),
            nodes: (0..=OBSERVER).map(|_| None).collect(),
        }
    }

    /// Starts the node at position `index` for the `run`-th time and waits until it runs.
    async fn launch(&mut self, index: u64, run: u64) {
        let context = self
            .context
            .child("node")
            .with_attribute("index", index)
            .with_attribute("run", run);
        let config = validator::Config {
            keys: Keys::from_seed(index),
            network: self.network.clone(),
            listen: address(index, run),
            connections: self.connections.clone(),
        };
        let (handle, started) = validator::start(context, config);
        let started = started.await.expect("node must start");
        self.nodes[index as usize] = Some((handle, started));
    }

    /// Stops the node at position `index`, as a crash would.
    async fn stop(&mut self, index: u64) {
        let (handle, _) = self.nodes[index as usize]
            .take()
            .expect("node must be running");
        handle.abort();
        let _ = handle.await;
    }

    /// Returns the handles of the running node at position `index`.
    fn node(&self, index: u64) -> &Started {
        let (_, started) = self.nodes[index as usize]
            .as_ref()
            .expect("node must be running");
        started
    }

    /// Returns the height of the last finalized block the application of `index` processed.
    fn tip(&self, index: u64) -> u64 {
        self.node(index)
            .application
            .tip()
            .map_or(0, |(height, _)| height.get())
    }

    /// Waits until the application of each of `nodes` has processed the block at `height`.
    async fn reach(&self, nodes: &[u64], height: u64) {
        while nodes.iter().any(|&index| self.tip(index) < height) {
            self.context.sleep(Duration::from_millis(10)).await;
        }
    }

    /// Returns the name of the node at position `index`.
    fn name(&self, index: u64) -> PublicKey {
        self.network.names()[index as usize].clone()
    }

    /// Returns the suite peers connect to the node at position `index` under in `era`.
    ///
    /// Both suites are built here, without [Identity::suite](crate::keys::Identity::suite). A
    /// sampled handshake belongs to an era only if its suite equals the value for that era.
    fn suite(&self, index: u64, era: Era) -> Suite {
        match era {
            Era::Classical => cups::Suite {
                handshake: multi::Suite::keyed::<ed25519::PublicKey, _>(
                    &sake::X25519,
                    Some(sake::Version::V0),
                ),
                version: Some(cups::Version::V0),
            },
            Era::PostQuantum => {
                let key = ml_dsa::PrivateKey::<MlDsa65>::from_seed(index).public_key();
                cups::Suite {
                    handshake: multi::Suite::labeled(key, &MlKem768, 0),
                    version: Some(cups::Version::V1),
                }
            }
        }
    }

    /// Returns the era of the suite `connection` ran under.
    ///
    /// # Panics
    ///
    /// Panics if the suite is neither of the two [World::suite] returns for the peer.
    fn era(&self, (_, peer, suite): &Connection) -> Era {
        let index = (0..=OBSERVER)
            .find(|&index| self.name(index) == *peer)
            .expect("peer must be a node of the network");
        [Era::Classical, Era::PostQuantum]
            .into_iter()
            .find(|&era| self.suite(index, era) == *suite)
            .expect("connection must run under a suite of the plan")
    }

    /// Returns whether the last handshake each of `nodes` completed with every other was
    /// post-quantum.
    fn upgraded(&self, nodes: &[u64]) -> bool {
        let connections = self.connections.latest();
        nodes.iter().all(|&local| {
            nodes.iter().filter(|&&peer| peer != local).all(|&peer| {
                let (local, peer) = (self.name(local), self.name(peer));
                connections
                    .iter()
                    .find(|(from, to, _)| *from == local && *to == peer)
                    .is_some_and(|connection| self.era(connection) == Era::PostQuantum)
            })
        })
    }

    /// Checks that every finalization the node at position `index` stores up to height
    /// `through` is a BLS12-381 certificate before the upgrade epoch and an ML-DSA-65
    /// certificate from it on, and that the node stores at least one of each.
    ///
    /// A node that synced a height by following parent digests stores no finalization for it.
    async fn check_finalizations(&self, index: u64, through: u64) {
        let epocher = PLAN.epocher();
        let (mut classical, mut post_quantum) = (0, 0);
        for height in (1..=through).map(Height::new) {
            let Some(finalization) = self.node(index).marshal.get_finalization(height).await else {
                continue;
            };
            let epoch = epocher.containing(height).unwrap().epoch();
            assert_eq!(finalization.epoch(), epoch);
            match (PLAN.era(epoch), &finalization.certificate) {
                (Era::Classical, either::Certificate::Left(_)) => classical += 1,
                (Era::PostQuantum, either::Certificate::Right(_)) => post_quantum += 1,
                (era, _) => panic!(
                    "node {index} must store a certificate of the {era:?} scheme at {height}"
                ),
            }
        }
        assert!(
            classical > 0,
            "node {index} must store a classical finalization"
        );
        assert!(
            post_quantum > 0,
            "node {index} must store a post-quantum finalization"
        );
    }
}

/// Runs the network through the upgrade with `seed` and returns a digest of the run.
///
/// ```text
///   epoch         0    1    2    3    4    5    6    7    8    9 ..
///   validator 0   ===================================================
///   validator 1   ===================================================
///   validator 2   ===================================================
///   validator 3   =======x                 ======x===================
///   observer                                          ===============
///   certificates  BLS12-381 | ML-DSA-65
/// ```
fn upgrade(seed: u64) -> String {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(600)));
    deterministic::Runner::new(config).start(|context| async move {
        // Start the validators and let them finalize under classical cryptography.
        let mut world = World::new(context);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &validators {
            world.launch(index, 0).await;
        }
        world.reach(&validators, 2).await;
        let handshakes = world.connections.latest();
        assert!(validators.iter().all(|&index| world.tip(index) < last(1)));
        assert!(!handshakes.is_empty());
        assert!(
            handshakes
                .iter()
                .all(|connection| world.era(connection) == Era::Classical)
        );

        // Stop one validator before the upgrade.
        world.reach(&[RESTARTED], first(1)).await;
        assert!(world.tip(RESTARTED) < last(1));
        world.stop(RESTARTED).await;

        // The other three finalize through the upgrade. Poll until the latest handshake in each
        // direction between them is post-quantum. Each poll checks, after reading the handshakes,
        // that none of them has processed the last block before `REJOIN_EPOCH`. A node evicts the
        // classical peer set of the last classical epoch when it enters `REJOIN_EPOCH`, after it is
        // delivered that block.
        let running = [0, 1, 2];
        world.reach(&running, first(PLAN.upgrade_epoch.get())).await;
        loop {
            let upgraded = world.upgraded(&running);
            assert!(
                running
                    .iter()
                    .all(|&index| world.tip(index) < last(REJOIN_EPOCH - 1)),
                "running validators must stay below the last block before REJOIN_EPOCH through \
                 the poll that finds every pair post-quantum"
            );
            if upgraded {
                break;
            }
            world.context.sleep(Duration::from_millis(10)).await;
        }

        // Wait until each of them has processed the second height of `REJOIN_EPOCH`, then
        // sample the classical handshake count.
        world.reach(&running, first(REJOIN_EPOCH) + 1).await;
        let classical = world.connections.classical();

        // Restart the stopped validator. It starts in epoch 1, before the upgrade, and catches up.
        world.launch(RESTARTED, 1).await;
        let target = world.tip(0) + PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Stop it again once it stores post-quantum certificates, and restart it. It names every
        // epoch it entered with the era it stored for it, and catches up.
        world.check_finalizations(RESTARTED, target).await;
        world.stop(RESTARTED).await;
        world.launch(RESTARTED, 2).await;
        let target = world.tip(0) + PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Start a node that has never run. It syncs every block from genesis.
        world.launch(OBSERVER, 0).await;
        let target = world.tip(0) + PLAN.epoch_length.get();
        let nodes: Vec<u64> = (0..=OBSERVER).collect();
        world.reach(&nodes, target).await;

        // The observer was delivered every block from genesis in order.
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Wait until the last handshake each node recorded with every other is post-quantum.
        // The classical handshake count still matches the sample taken above.
        while !world.upgraded(&nodes) {
            world.context.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            world.connections.classical(),
            classical,
            "no classical handshake may complete after the sample"
        );

        // Every node stores certificates of both schemes, each in the epochs of its era, and
        // all of them hold the same chain.
        let mut digests = Vec::new();
        for &index in &nodes {
            world.check_finalizations(index, target).await;
            let info = world
                .node(index)
                .marshal
                .get_info(Height::new(target))
                .await;
            let (_, digest) = info.expect("node must hold the block at the target height");
            digests.push(digest);
        }
        assert!(digests.iter().all(|digest| *digest == digests[0]));
        format!("{}-{}", world.context.auditor().state(), digests[0])
    })
}

/// Checks that a network of four validators upgrades its handshake, its record protocol, and
/// its certificates at an epoch boundary without stopping:
///
/// - every application finalizes blocks well past the upgrade
/// - every stored finalization is a certificate of the scheme of its epoch
/// - connections run under the classical suite before the upgrade and under the
///   post-quantum suite after it
/// - the running validators move to the post-quantum suite before they evict the classical one
/// - a validator stopped before the upgrade and restarted long after it catches up
/// - that validator catches up again after a restart with post-quantum certificates on disk
/// - a node that joins after the upgrade is delivered every block from genesis, in order
/// - two runs with the same seed end in the same state
#[test]
fn network_upgrades_without_stopping() {
    let state = upgrade(0);
    assert_eq!(state, upgrade(0));
}
