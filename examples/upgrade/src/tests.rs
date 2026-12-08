//! End-to-end runs of fixed and dynamic multi-era cryptography switching on the deterministic
//! runtime, over real lookup networking.

use crate::{
    config::{Era, Plan, TRACKED_PEER_SETS},
    handshake::{Connection, Connections},
    keys::{Keys, Network, Suite},
    types::{Block, Certificate, Digest, PublicKey},
    validator::{self, Started},
};
use commonware_consensus::{
    Epochable as _,
    types::{Epoch, Epocher as _, Height},
};
use commonware_cryptography::{Digestible as _, Signer as _, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_cryptography_falcon::{self as falcon, Falcon512};
use commonware_math::algebra::Random as _;
use commonware_runtime::{Clock as _, Handle, Runner as _, Supervisor as _, deterministic};
use commonware_stream::{
    cups,
    sake::{self, multi},
};
use commonware_utils::NZU64;
use rand::{SeedableRng as _, rngs::StdRng};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

/// Fixed upgrade plan: epochs of five heights, upgraded at epoch 2.
///
/// ```text
///   epoch      0        1        2          3          4          5          6 ..
///   heights    0..=4    5..=9    10..=14    15..=19    20..=24    25..=29    30..
///   era        Classical         MlDsa
/// ```
const FIXED_UPGRADE_EPOCH: u64 = 2;
const FIXED_PLAN: Plan = Plan::fixed(NZU64!(5), Epoch::new(FIXED_UPGRADE_EPOCH));

/// Random multi-era plan: epochs of four heights, choosing Classical, MlDsa, or Falcon at each
/// epoch boundary from the finalized boundary block digest.
const RANDOM_PLAN: Plan = Plan::random(NZU64!(4));

/// Number of validators. They take positions zero to three.
const VALIDATORS: u64 = 4;

/// Position of the validator that stops, restarts later, and restarts once more.
const RESTARTED: u64 = 3;

/// Position of the node that joins late and does not vote.
const OBSERVER: u64 = 4;

/// Epoch the validators that keep running reach before a node rejoins in fixed mode. A node tracks
/// [TRACKED_PEER_SETS] peer sets and registers one per epoch from the upgrade on. In this epoch
/// they are the sets of the upgrade epoch to this one, none of which names a classical suite, so
/// a node that is behind is reached only under the ML-DSA suite.
const REJOIN_EPOCH: u64 = FIXED_UPGRADE_EPOCH + TRACKED_PEER_SETS.get() as u64 - 1;

/// Returns the address of the node at position `index` in its `run`.
///
/// The deterministic network never frees a bound port, so a node that restarts needs a new
/// one.
fn address(index: u64, run: u64) -> SocketAddr {
    let port = 9_000 + 100 * u16::try_from(run).unwrap() + u16::try_from(index).unwrap();
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// The nodes of one test network and what they share.
struct World {
    context: deterministic::Context,
    network: Network,
    connections: Connections,
    nodes: Vec<Option<(Handle<()>, Started)>>,
}

impl World {
    /// Returns a network of [VALIDATORS] validators and one observer on `plan`, with no node
    /// running.
    ///
    /// Peers dial the validator that restarts at the address of its second run. In its other
    /// runs no peer reaches it, and it connects by dialing them.
    fn new(context: deterministic::Context, plan: Plan) -> Self {
        let network = Network::from_seeds(plan, VALIDATORS, 1, |index| {
            address(index, u64::from(index == RESTARTED))
        });
        Self {
            context,
            network,
            connections: Connections::default(),
            nodes: (0..=OBSERVER).map(|_| None).collect(),
        }
    }

    /// Returns the first height of `epoch`.
    fn first(&self, epoch: u64) -> u64 {
        self.network
            .plan
            .epocher()
            .first(Epoch::new(epoch))
            .unwrap()
            .get()
    }

    /// Returns the last height of `epoch`.
    fn last(&self, epoch: u64) -> u64 {
        self.network
            .plan
            .epocher()
            .last(Epoch::new(epoch))
            .unwrap()
            .get()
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
    /// All three suites are built here without [Identity::suite](crate::keys::Identity::suite). A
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
            Era::MlDsa => {
                let key = ml_dsa::PrivateKey::<MlDsa65>::from_seed(index).public_key();
                cups::Suite {
                    handshake: multi::Suite::labeled(key, &MlKem768, 0),
                    version: Some(cups::Version::V1),
                }
            }
            Era::Falcon => {
                let key =
                    falcon::PrivateKey::<Falcon512>::random(StdRng::seed_from_u64(index))
                        .public_key();
                cups::Suite {
                    handshake: multi::Suite::labeled(key, &MlKem768, 1),
                    version: Some(cups::Version::V1),
                }
            }
        }
    }

    /// Returns the era of the suite `connection` ran under.
    ///
    /// # Panics
    ///
    /// Panics if the suite is none of the three [World::suite] returns for the peer.
    fn era(&self, (_, peer, suite): &Connection) -> Era {
        let index = (0..=OBSERVER)
            .find(|&index| self.name(index) == *peer)
            .expect("peer must be a node of the network");
        Era::ALL
            .into_iter()
            .find(|&era| self.suite(index, era) == *suite)
            .expect("connection must run under a suite of the plan")
    }

    /// Returns whether the last handshake each of `nodes` completed with every other was under
    /// `target`.
    fn all_handshakes_in(&self, nodes: &[u64], target: Era) -> bool {
        let connections = self.connections.latest();
        nodes.iter().all(|&local| {
            nodes.iter().filter(|&&peer| peer != local).all(|&peer| {
                let (local, peer) = (self.name(local), self.name(peer));
                connections
                    .iter()
                    .find(|(from, to, _)| *from == local && *to == peer)
                    .is_some_and(|connection| self.era(connection) == target)
            })
        })
    }

    /// Returns the expected [Era] for `epoch` on node `index`, derived from its finalized
    /// boundary parent block.
    async fn expected_era(&self, index: u64, epoch: Epoch) -> Era {
        let epocher = self.network.plan.epocher();
        let parent_digest: Digest = match epoch.previous() {
            None => Block::genesis().digest(),
            Some(prev) => {
                let parent_height = epocher.last(prev).expect("epocher must cover every epoch");
                self.node(index)
                    .marshal
                    .get_block(parent_height)
                    .await
                    .expect("node must hold finalized boundary block")
                    .digest()
            }
        };
        self.network.plan.era(epoch, parent_digest)
    }

    /// Checks that every finalization the node at position `index` stores up to height
    /// `through` matches the expected scheme of its epoch, and returns the set of eras observed.
    ///
    /// A node that synced a height by following parent digests stores no finalization for it.
    async fn check_finalizations(&self, index: u64, through: u64) -> BTreeSet<u8> {
        let epocher = self.network.plan.epocher();
        let mut seen = BTreeSet::new();
        for height in (1..=through).map(Height::new) {
            let Some(finalization) = self.node(index).marshal.get_finalization(height).await else {
                continue;
            };
            let epoch = epocher.containing(height).unwrap().epoch();
            assert_eq!(finalization.epoch(), epoch);
            let expected = self.expected_era(index, epoch).await;
            match (expected, &finalization.certificate) {
                (Era::Classical, Certificate::Classical(_))
                | (Era::MlDsa, Certificate::MlDsa(_))
                | (Era::Falcon, Certificate::Falcon(_)) => {
                    seen.insert(expected.to_u8());
                }
                (era, _) => panic!(
                    "node {index} must store a certificate of the {era:?} scheme at {height}"
                ),
            }
        }
        seen
    }
}

/// Runs the network through the fixed upgrade with `seed` and returns a digest of the run.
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
        let mut world = World::new(context, FIXED_PLAN);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &validators {
            world.launch(index, 0).await;
        }
        world.reach(&validators, 2).await;
        let handshakes = world.connections.latest();
        assert!(validators.iter().all(|&index| world.tip(index) < world.last(1)));
        assert!(!handshakes.is_empty());
        assert!(
            handshakes
                .iter()
                .all(|connection| world.era(connection) == Era::Classical)
        );

        // Stop one validator before the upgrade.
        world.reach(&[RESTARTED], world.first(1)).await;
        assert!(world.tip(RESTARTED) < world.last(1));
        world.stop(RESTARTED).await;

        // The other three finalize through the upgrade. Poll until the latest handshake in each
        // direction between them is ML-DSA. Each poll checks, after reading the handshakes, that
        // none of them has processed the last block before `REJOIN_EPOCH`.
        let running = [0, 1, 2];
        world.reach(&running, world.first(FIXED_UPGRADE_EPOCH)).await;
        loop {
            let upgraded = world.all_handshakes_in(&running, Era::MlDsa);
            assert!(
                running
                    .iter()
                    .all(|&index| world.tip(index) < world.last(REJOIN_EPOCH - 1)),
                "running validators must stay below the last block before REJOIN_EPOCH through                  the poll that finds every pair upgraded"
            );
            if upgraded {
                break;
            }
            world.context.sleep(Duration::from_millis(10)).await;
        }

        // Wait until each of them has processed the second height of `REJOIN_EPOCH`, then
        // sample the classical handshake count.
        world.reach(&running, world.first(REJOIN_EPOCH) + 1).await;
        let classical = world.connections.classical();

        // Restart the stopped validator. It starts in epoch 1, before the upgrade, and catches up.
        world.launch(RESTARTED, 1).await;
        let target = world.tip(0) + FIXED_PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Stop it again once it stores ML-DSA certificates, and restart it. It names every epoch
        // it entered with the era it stored for it, and catches up.
        let seen = world.check_finalizations(RESTARTED, target).await;
        assert!(seen.contains(&Era::Classical.to_u8()));
        assert!(seen.contains(&Era::MlDsa.to_u8()));
        world.stop(RESTARTED).await;
        world.launch(RESTARTED, 2).await;
        let target = world.tip(0) + FIXED_PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Start a node that has never run. It syncs every block from genesis.
        world.launch(OBSERVER, 0).await;
        let target = world.tip(0) + FIXED_PLAN.epoch_length.get();
        let nodes: Vec<u64> = (0..=OBSERVER).collect();
        world.reach(&nodes, target).await;

        // The observer was delivered every block from genesis in order.
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Wait until the last handshake each node recorded with every other is ML-DSA.
        // The classical handshake count still matches the sample taken above.
        while !world.all_handshakes_in(&nodes, Era::MlDsa) {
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
            let seen = world.check_finalizations(index, target).await;
            assert!(seen.contains(&Era::Classical.to_u8()));
            assert!(seen.contains(&Era::MlDsa.to_u8()));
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

/// Runs the network in dynamic random mode across BLS12-381, ML-DSA-65, and Falcon-512, verifying
/// live certificate and handshake switching across all three eras, crash recovery, and late sync.
fn random_eras(seed: u64) -> String {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(600)));
    deterministic::Runner::new(config).start(|context| async move {
        let mut world = World::new(context, RANDOM_PLAN);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &validators {
            world.launch(index, 0).await;
        }

        // Advance until all three certificate schemes have been produced and at least three
        // handshake suites have completed live transitions.
        let mut epoch = 0u64;
        loop {
            epoch += 1;
            let height = world.last(epoch);
            world.reach(&validators, height).await;
            let seen_certs = world.check_finalizations(0, height).await;
            let seen_handshakes = Era::ALL
                .into_iter()
                .all(|era| world.connections.count(era) > 0);
            if seen_certs.len() == Era::ALL.len() && seen_handshakes && epoch >= 5 {
                break;
            }
            assert!(
                epoch < 24,
                "random mode must exercise all three eras within 24 epochs"
            );
        }

        // Stop one validator, let the others advance two more epochs across random boundaries,
        // then restart it and confirm it catches up using its persisted epoch schedule.
        world.stop(RESTARTED).await;
        let running = [0, 1, 2];
        epoch += 2;
        world.reach(&running, world.last(epoch)).await;
        world.launch(RESTARTED, 1).await;
        epoch += 1;
        world.reach(&validators, world.last(epoch)).await;

        // Start a late observer from genesis and confirm it derives every epoch's era from the
        // finalized boundary blocks and syncs the entire multi-era chain.
        world.launch(OBSERVER, 0).await;
        epoch += 1;
        let target = world.last(epoch);
        let nodes: Vec<u64> = (0..=OBSERVER).collect();
        world.reach(&nodes, target).await;
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Every node stores valid certificates matching each epoch's dynamically chosen era
        // across all three schemes, and all nodes agree on the chain tip.
        let mut digests = Vec::new();
        for &index in &nodes {
            let seen = world.check_finalizations(index, target).await;
            assert_eq!(
                seen.len(),
                Era::ALL.len(),
                "node {index} must store certificates from all three eras"
            );
            let (_, digest) = world
                .node(index)
                .marshal
                .get_info(Height::new(target))
                .await
                .expect("node must hold the block at the target height");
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
/// - connections run under the classical suite before the upgrade and under the ML-DSA suite
///   after it
/// - the running validators move to the ML-DSA suite before they evict the classical one
/// - a validator stopped before the upgrade and restarted long after it catches up
/// - that validator catches up again after a restart with ML-DSA certificates on disk
/// - a node that joins after the upgrade is delivered every block from genesis, in order
/// - two runs with the same seed end in the same state
#[test]
fn network_upgrades_without_stopping() {
    let state = upgrade(0);
    assert_eq!(state, upgrade(0));
}

/// Checks that a network of four validators dynamically switches across BLS12-381, ML-DSA-65, and
/// Falcon-512 certificates and handshakes at epoch boundaries derived from finalized blocks:
///
/// - all three certificate schemes and all three handshake suites are exercised live
/// - one untagged marshal archive holds certificates of all three schemes
/// - a validator stopped mid-run catches up after restart with all three eras on disk
/// - a late observer derives every epoch's era from finalized boundary blocks from genesis
/// - two runs with the same seed end in the same state
#[test]
fn network_switches_randomly_across_three_eras() {
    let state = random_eras(0);
    assert_eq!(state, random_eras(0));
}
