//! End-to-end runs of both upgrades, and of a node that joins two eras behind, on the
//! deterministic runtime, over real lookup networking.

use crate::{
    config::{Dissemination, Era, Plan, TRACKED_PEER_SETS},
    handshake::{Connection, Connections},
    keys::{Keys, Network, Suite},
    types::{Certificate, Digest, PublicKey},
    validator::{self, Started},
};
use commonware_consensus::{
    Epochable as _,
    types::{Epoch, Epocher as _, Height},
};
use commonware_cryptography::{Digestible as _, Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{self as fn_dsa, FnDsa512};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_math::algebra::Random as _;
use commonware_runtime::{Clock as _, Handle, Runner as _, Supervisor as _, deterministic};
use commonware_stream::{cups, sake};
use commonware_utils::NZU64;
use rand::{SeedableRng as _, rngs::StdRng};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

/// Plan of the test network: epochs of five heights, ML-DSA and coding marshal from epoch 2, and
/// FN-DSA from epoch 20.
///
/// ```text
///   epoch          0        1        2          ..   19         20          ..
///   heights        0..=4    5..=9    10..=14    ..   95..=99    100..=104   ..
///   era            Classical         MlDsa                      FnDsa
///   dissemination  Standard          Coding
/// ```
const ML_DSA_EPOCH: u64 = 2;
const FN_DSA_EPOCH: u64 = 20;
const PLAN: Plan = Plan::new(
    NZU64!(5),
    Epoch::new(ML_DSA_EPOCH),
    Epoch::new(FN_DSA_EPOCH),
);

/// Number of validators. They take positions zero to three.
const VALIDATORS: u64 = 4;

/// Position of the validator that stops before each upgrade and restarts after it, and restarts
/// once more in between.
const RESTARTED: u64 = 3;

/// Position of the node that joins late and does not vote.
const OBSERVER: u64 = 4;

/// Epoch the validators that keep running reach before a node rejoins. A node tracks
/// [TRACKED_PEER_SETS] peer sets and registers two per epoch from [ML_DSA_EPOCH] until
/// [FN_DSA_EPOCH]. In this epoch they are sets of [ML_DSA_EPOCH] to this one, none of which names
/// a classical suite, so a node that is behind is reached only under the ML-DSA suite.
const ML_DSA_REJOIN_EPOCH: u64 = ML_DSA_EPOCH + (TRACKED_PEER_SETS.get() as u64).div_ceil(2) - 1;

/// First epoch in which the nodes that keep running accept only FN-DSA handshakes. A node
/// registers one set per epoch from [FN_DSA_EPOCH] on. In this epoch its tracked sets are those
/// of [FN_DSA_EPOCH] to this one, none of which names an ML-DSA suite.
const FN_DSA_EVICTION_EPOCH: u64 = FN_DSA_EPOCH + TRACKED_PEER_SETS.get() as u64 - 1;

/// Plan of [network_reaches_a_node_two_eras_behind]: epochs of five heights, ML-DSA and coding
/// marshal from epoch 1, and FN-DSA from epoch 2.
const BEHIND_PLAN: Plan = Plan::new(NZU64!(5), Epoch::new(1), Epoch::new(2));

/// Epoch the validators of [BEHIND_PLAN] reach before a node starts from genesis, two eras behind
/// them. They accept its classical dials until they enter epoch 15 ([TRACKED_PEER_SETS] sets after
/// the last classical set). Their refused FN-DSA dials keep it in the connection cooldown, so it
/// can take several epochs before one of its dials is accepted.
const BEHIND_JOIN_EPOCH: u64 = 6;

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
    fn suite(&self, index: u64, era: Era) -> Suite {
        match era {
            Era::Classical => cups::Suite::new(
                sake::Suite::keyed::<ed25519::PublicKey, _>(sake::X25519, sake::Version::V0),
                cups::Version::V0,
            ),
            Era::MlDsa => {
                let key = ml_dsa::PrivateKey::<MlDsa65>::from_seed(index).public_key();
                cups::Suite::new(sake::Suite::named(key, MlKem768, 0), cups::Version::V1)
            }
            Era::FnDsa => {
                let key = fn_dsa::PrivateKey::<FnDsa512>::random(StdRng::seed_from_u64(index))
                    .public_key();
                cups::Suite::new(sake::Suite::named(key, MlKem768, 1), cups::Version::V1)
            }
        }
    }

    /// Returns the era of the suite `connection` ran under.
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

    /// Checks that every finalization node `index` stores up to `through` lives in the expected
    /// marshal (`standard` or `coding`) and carries a certificate of the expected scheme, and
    /// returns the sets of observed eras and dissemination modes.
    async fn check_finalizations(
        &self,
        index: u64,
        through: u64,
    ) -> (BTreeSet<u8>, BTreeSet<Dissemination>) {
        let plan = self.network.plan;
        let epocher = plan.epocher();
        let mut seen_eras = BTreeSet::new();
        let mut seen_modes = BTreeSet::new();
        for height in (1..=through).map(Height::new) {
            let epoch = epocher.containing(height).unwrap().epoch();
            let (expected_era, expected_mode) = (plan.era(epoch), plan.dissemination(epoch));
            let std_fin = self.node(index).standard.get_finalization(height).await;
            let coding_fin = self.node(index).coding.get_finalization(height).await;
            let cert = match expected_mode {
                Dissemination::Standard => {
                    assert!(
                        coding_fin.is_none(),
                        "node {index} must not store a coding finalization for standard height {height}"
                    );
                    let Some(fin) = std_fin else {
                        continue;
                    };
                    assert_eq!(fin.epoch(), epoch);
                    fin.certificate
                }
                Dissemination::Coding => {
                    assert!(
                        std_fin.is_none(),
                        "node {index} must not store a standard finalization for coding height {height}"
                    );
                    let Some(fin) = coding_fin else {
                        continue;
                    };
                    assert_eq!(fin.epoch(), epoch);
                    fin.certificate
                }
            };
            match (expected_era, &cert) {
                (Era::Classical, Certificate::Classical(_))
                | (Era::MlDsa, Certificate::MlDsa(_))
                | (Era::FnDsa, Certificate::FnDsa(_)) => {
                    seen_eras.insert(expected_era.to_u8());
                    seen_modes.insert(expected_mode);
                }
                (era, _) => panic!(
                    "node {index} must store a certificate of the {era:?} scheme at {height}"
                ),
            }
        }
        (seen_eras, seen_modes)
    }

    /// Returns the finalized block digest at `height` on node `index`.
    async fn block_digest(&self, index: u64, height: u64) -> Digest {
        let plan = self.network.plan;
        let height = Height::new(height);
        let epoch = plan.epocher().containing(height).unwrap().epoch();
        match plan.dissemination(epoch) {
            Dissemination::Standard => {
                self.node(index)
                    .standard
                    .get_info(height)
                    .await
                    .expect("node must hold standard block at target height")
                    .1
            }
            Dissemination::Coding => {
                self.node(index)
                    .coding
                    .get_info(height)
                    .await
                    .expect("node must hold coding block at target height")
                    .1
            }
        }
    }

    /// Checks that the coding marshal of node `index` holds the blocks around the start of
    /// `epoch` as one chain, so no anchor stands in for the last block of the epoch before.
    async fn coding_chain_continues(&self, index: u64, epoch: u64) {
        let last = self.last(epoch - 1);
        let mut parent = None;
        for height in (last - 1..=last + 1).map(Height::new) {
            let block = self
                .node(index)
                .coding
                .get_block(height)
                .await
                .expect("node must hold coding block around the epoch boundary");
            if let Some(parent) = parent {
                assert_eq!(
                    block.inner().parent,
                    parent,
                    "node {index} must hold one chain across epoch {epoch} at {height}"
                );
            }
            parent = Some(block.digest());
        }
    }
}

/// Runs the network through both upgrades with `seed` and returns a digest of the run.
///
/// ```text
///   epoch          0         5         10        15        20        25        30        35 ..
///   validator 0    ==========================================================================
///   validator 1    ==========================================================================
///   validator 2    ==========================================================================
///   validator 3    ===x              ======x==============x==================================
///   observer                                   ==============================================
///   certificates   BLS ML-DSA-65                           FN-DSA-512
///   marshal        std coding
///   evicted                          ^ classical                                         ^ ML-DSA
/// ```
fn upgrade(seed: u64) -> String {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(600)));
    deterministic::Runner::new(config).start(|context| async move {
        // Start the validators and let them finalize under classical cryptography and standard
        // marshal.
        let mut world = World::new(context, PLAN);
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

        // The other three finalize through the upgrade (ML-DSA + Coding). Poll until the latest
        // handshake in each direction between them is ML-DSA.
        let running = [0, 1, 2];
        world.reach(&running, world.first(ML_DSA_EPOCH)).await;
        loop {
            let upgraded = world.all_handshakes_in(&running, Era::MlDsa);
            assert!(
                running
                    .iter()
                    .all(|&index| world.tip(index) < world.last(ML_DSA_REJOIN_EPOCH - 1)),
                "running validators must stay below the last block before ML_DSA_REJOIN_EPOCH through the poll that finds every pair upgraded"
            );
            if upgraded {
                break;
            }
            world.context.sleep(Duration::from_millis(10)).await;
        }

        // Wait until each of them has processed the second height of `ML_DSA_REJOIN_EPOCH`, then
        // sample the classical handshake count.
        world.reach(&running, world.first(ML_DSA_REJOIN_EPOCH) + 1).await;
        let classical = world.connections.classical();

        // Restart the stopped validator. It starts in epoch 1 (Standard) and catches up across
        // the Standard -> Coding boundary into ML-DSA + Coding.
        world.launch(RESTARTED, 1).await;
        let target = world.tip(0) + PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Stop it again once it stores ML-DSA + Coding certificates, and restart it.
        let (seen_eras, seen_modes) = world.check_finalizations(RESTARTED, target).await;
        assert!(seen_eras.contains(&Era::Classical.to_u8()));
        assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
        assert!(seen_modes.contains(&Dissemination::Standard));
        assert!(seen_modes.contains(&Dissemination::Coding));
        world.stop(RESTARTED).await;
        world.launch(RESTARTED, 2).await;
        let target = world.tip(0) + PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Start a node that has never run. It syncs every block from genesis across both marshals.
        world.launch(OBSERVER, 0).await;
        let target = world.tip(0) + PLAN.epoch_length.get();
        let nodes: Vec<u64> = (0..=OBSERVER).collect();
        world.reach(&nodes, target).await;

        // The observer was delivered every block from genesis in contiguous order.
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Wait until the last handshake each node recorded with every other is ML-DSA.
        while !world.all_handshakes_in(&nodes, Era::MlDsa) {
            world.context.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            world.connections.classical(),
            classical,
            "no classical handshake may complete after the sample"
        );

        // Every node stores certificates of both schemes in the right marshal and agrees on the
        // tip.
        let mut digests = Vec::new();
        for &index in &nodes {
            let (seen_eras, seen_modes) = world.check_finalizations(index, target).await;
            assert!(seen_eras.contains(&Era::Classical.to_u8()));
            assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
            assert!(seen_modes.contains(&Dissemination::Standard));
            assert!(seen_modes.contains(&Dissemination::Coding));
            digests.push(world.block_digest(index, target).await);
        }
        assert!(digests.iter().all(|digest| *digest == digests[0]));

        // Stop the restarted validator again before the FN-DSA upgrade.
        assert!(world.tip(RESTARTED) < world.last(FN_DSA_EPOCH - 1));
        world.stop(RESTARTED).await;

        // The other validators and the observer finalize through the FN-DSA upgrade on the coding
        // marshal. Poll until the latest handshake in each direction between them is FN-DSA.
        let running = [0, 1, 2, OBSERVER];
        world.reach(&running, world.first(FN_DSA_EPOCH)).await;
        loop {
            let upgraded = world.all_handshakes_in(&running, Era::FnDsa);
            assert!(
                running
                    .iter()
                    .all(|&index| world.tip(index) < world.last(FN_DSA_EVICTION_EPOCH - 1)),
                "running nodes must stay below the last block before FN_DSA_EVICTION_EPOCH through the poll that finds every pair upgraded"
            );
            if upgraded {
                break;
            }
            world.context.sleep(Duration::from_millis(10)).await;
        }

        // Restart the stopped validator while the others still accept ML-DSA. It starts in an
        // ML-DSA epoch and catches up across the FN-DSA upgrade, which keeps the coding marshal.
        world.launch(RESTARTED, 3).await;

        // Wait until each running node has processed the second height of
        // `FN_DSA_EVICTION_EPOCH`, then sample the ML-DSA handshake count.
        world.reach(&running, world.first(FN_DSA_EVICTION_EPOCH) + 1).await;
        let ml_dsa = world.connections.count(Era::MlDsa);
        let target = world.tip(0) + PLAN.epoch_length.get();
        world.reach(&nodes, target).await;

        // Wait until the last handshake each node recorded with every other is FN-DSA.
        while !world.all_handshakes_in(&nodes, Era::FnDsa) {
            world.context.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            world.connections.count(Era::MlDsa),
            ml_dsa,
            "no ML-DSA handshake may complete after the sample"
        );

        // Every node stores certificates of all three schemes in the right marshal, holds one
        // coding chain across the FN-DSA upgrade, and agrees on the tip.
        let mut digests = Vec::new();
        for &index in &nodes {
            let (seen_eras, seen_modes) = world.check_finalizations(index, target).await;
            assert!(seen_eras.contains(&Era::Classical.to_u8()));
            assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
            assert!(seen_eras.contains(&Era::FnDsa.to_u8()));
            assert!(seen_modes.contains(&Dissemination::Standard));
            assert!(seen_modes.contains(&Dissemination::Coding));
            world.coding_chain_continues(index, FN_DSA_EPOCH).await;
            digests.push(world.block_digest(index, target).await);
        }
        assert!(digests.iter().all(|digest| *digest == digests[0]));
        format!("{}-{}", world.context.auditor().state(), digests[0])
    })
}

/// Runs four validators of [BEHIND_PLAN] far into the FN-DSA era, then starts a node from genesis,
/// two eras behind them, and returns a digest of the run.
fn behind(seed: u64) -> String {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(600)));
    deterministic::Runner::new(config).start(|context| async move {
        // Start the validators and let them finalize far into the FN-DSA era.
        let mut world = World::new(context, BEHIND_PLAN);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &validators {
            world.launch(index, 0).await;
        }
        world
            .reach(&validators, world.first(BEHIND_JOIN_EPOCH))
            .await;
        let classical = world.connections.classical();

        // Start a node from genesis. It dials the classical suite, which the validators still
        // accept, and syncs every block across both upgrades and both marshals.
        world.launch(OBSERVER, 0).await;
        let target = world.tip(0) + BEHIND_PLAN.epoch_length.get();
        let nodes: Vec<u64> = (0..=OBSERVER).collect();
        world.reach(&nodes, target).await;
        assert!(
            world.connections.classical() > classical,
            "the node that is behind must connect under the classical suite"
        );
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Wait until the last handshake each node recorded with every other is FN-DSA.
        while !world.all_handshakes_in(&nodes, Era::FnDsa) {
            world.context.sleep(Duration::from_millis(10)).await;
        }

        // The observer stores certificates of all three schemes in the right marshal, and every
        // node agrees on the tip.
        let (seen_eras, seen_modes) = world.check_finalizations(OBSERVER, target).await;
        assert!(seen_eras.contains(&Era::Classical.to_u8()));
        assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
        assert!(seen_eras.contains(&Era::FnDsa.to_u8()));
        assert!(seen_modes.contains(&Dissemination::Standard));
        assert!(seen_modes.contains(&Dissemination::Coding));
        let mut digests = Vec::new();
        for &index in &nodes {
            digests.push(world.block_digest(index, target).await);
        }
        assert!(digests.iter().all(|digest| *digest == digests[0]));
        format!("{}-{}", world.context.auditor().state(), digests[0])
    })
}

/// Checks that a network of four validators upgrades its handshake, record protocol, certificate
/// scheme, and marshal dissemination (`standard` -> `coding`) at one epoch boundary, and its
/// handshake and certificate scheme on the same marshal at a later one, without stopping.
#[test]
fn network_upgrades_without_stopping() {
    let state = upgrade(0);
    assert_eq!(state, upgrade(0));
}

/// Checks that validators far into the FN-DSA era reach a node that starts from genesis, two eras
/// behind them, and that it catches up.
#[test]
fn network_reaches_a_node_two_eras_behind() {
    let state = behind(0);
    assert_eq!(state, behind(0));
}
