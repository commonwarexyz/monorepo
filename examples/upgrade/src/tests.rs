//! End-to-end runs of fixed and dynamic multi-era cryptography and marshal (`standard` <->
//! `coding`) switching on the deterministic runtime, over real lookup networking.

use crate::{
    config::{Dissemination, Era, Plan, TRACKED_PEER_SETS},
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

/// Fixed upgrade plan: epochs of five heights, upgrading from Classical + Standard to
/// MlDsa + Coding at epoch 2.
///
/// ```text
///   epoch          0        1        2          3          4          5          6 ..
///   heights        0..=4    5..=9    10..=14    15..=19    20..=24    25..=29    30..
///   era            Classical         MlDsa
///   dissemination  Standard          Coding
/// ```
const FIXED_UPGRADE_EPOCH: u64 = 2;
const FIXED_PLAN: Plan = Plan::fixed(NZU64!(5), Epoch::new(FIXED_UPGRADE_EPOCH));

/// Random multi-era plan: epochs of four heights, choosing `(Era, Dissemination)` at each epoch
/// boundary from the finalized boundary block digest.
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
            Era::Classical => cups::Suite::new(sake::Suite::keyed::<ed25519::PublicKey, _>(
                sake::X25519,
                Some(sake::Version::V0),
            ))
            .with_version(cups::Version::V0),
            Era::MlDsa => {
                let key = ml_dsa::PrivateKey::<MlDsa65>::from_seed(index).public_key();
                cups::Suite::new(sake::Suite::named(key, MlKem768, 0))
                    .with_version(cups::Version::V1)
            }
            Era::FnDsa => {
                let key = fn_dsa::PrivateKey::<FnDsa512>::random(StdRng::seed_from_u64(index))
                    .public_key();
                cups::Suite::new(sake::Suite::named(key, MlKem768, 1))
                    .with_version(cups::Version::V1)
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

    /// Derives `(Era, Dissemination)` for every epoch `0..=max_epoch` from node `index`'s
    /// finalized boundary blocks.
    async fn expected_schedule(&self, index: u64, max_epoch: Epoch) -> Vec<(Era, Dissemination)> {
        let epocher = self.network.plan.epocher();
        let mut schedule = Vec::with_capacity(max_epoch.get() as usize + 1);
        for epoch_num in 0..=max_epoch.get() {
            let epoch = Epoch::new(epoch_num);
            let parent_digest: Digest = match epoch.previous() {
                None => Block::genesis().digest(),
                Some(prev) => {
                    let parent_height = epocher.last(prev).expect("epocher must cover every epoch");
                    let (_, prev_dissemination) = schedule[prev.get() as usize];
                    match prev_dissemination {
                        Dissemination::Standard => self
                            .node(index)
                            .standard
                            .get_block(parent_height)
                            .await
                            .expect("node must hold standard boundary block")
                            .digest(),
                        Dissemination::Coding => self
                            .node(index)
                            .coding
                            .get_block(parent_height)
                            .await
                            .expect("node must hold coding boundary block")
                            .digest(),
                    }
                }
            };
            let era = self.network.plan.era(epoch, parent_digest);
            let dissemination = self.network.plan.dissemination(epoch, parent_digest);
            schedule.push((era, dissemination));
        }
        schedule
    }

    /// Checks that every finalization node `index` stores up to `through` lives in the expected
    /// marshal (`standard` or `coding`) and carries a certificate of the expected scheme, and
    /// returns the sets of observed eras and dissemination modes.
    async fn check_finalizations(
        &self,
        index: u64,
        through: u64,
    ) -> (BTreeSet<u8>, BTreeSet<Dissemination>) {
        let epocher = self.network.plan.epocher();
        let max_epoch = epocher.containing(Height::new(through)).unwrap().epoch();
        let schedule = self.expected_schedule(index, max_epoch).await;
        let mut seen_eras = BTreeSet::new();
        let mut seen_modes = BTreeSet::new();
        for height in (1..=through).map(Height::new) {
            let epoch = epocher.containing(height).unwrap().epoch();
            let (expected_era, expected_mode) = schedule[epoch.get() as usize];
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
        let epocher = self.network.plan.epocher();
        let height = Height::new(height);
        let epoch = epocher.containing(height).unwrap().epoch();
        let schedule = self.expected_schedule(index, epoch).await;
        let (_, mode) = schedule[epoch.get() as usize];
        match mode {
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
}

/// Runs the network through the fixed upgrade with `seed` and returns a digest of the run.
///
/// ```text
///   epoch          0    1    2    3    4    5    6    7    8    9 ..
///   validator 0    ===================================================
///   validator 1    ===================================================
///   validator 2    ===================================================
///   validator 3    =======x                 ======x===================
///   observer                                           ===============
///   certificates   BLS12-381 | ML-DSA-65
///   marshal        Standard  | Coding
/// ```
fn upgrade(seed: u64) -> String {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(600)));
    deterministic::Runner::new(config).start(|context| async move {
        // Start the validators and let them finalize under classical cryptography and standard marshal.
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

        // The other three finalize through the upgrade (ML-DSA + Coding). Poll until the latest
        // handshake in each direction between them is ML-DSA.
        let running = [0, 1, 2];
        world.reach(&running, world.first(FIXED_UPGRADE_EPOCH)).await;
        loop {
            let upgraded = world.all_handshakes_in(&running, Era::MlDsa);
            assert!(
                running
                    .iter()
                    .all(|&index| world.tip(index) < world.last(REJOIN_EPOCH - 1)),
                "running validators must stay below the last block before REJOIN_EPOCH through the poll that finds every pair upgraded"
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

        // Restart the stopped validator. It starts in epoch 1 (Standard) and catches up across
        // the Standard -> Coding boundary into ML-DSA + Coding.
        world.launch(RESTARTED, 1).await;
        let target = world.tip(0) + FIXED_PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Stop it again once it stores ML-DSA + Coding certificates, and restart it.
        let (seen_eras, seen_modes) = world.check_finalizations(RESTARTED, target).await;
        assert!(seen_eras.contains(&Era::Classical.to_u8()));
        assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
        assert!(seen_modes.contains(&Dissemination::Standard));
        assert!(seen_modes.contains(&Dissemination::Coding));
        world.stop(RESTARTED).await;
        world.launch(RESTARTED, 2).await;
        let target = world.tip(0) + FIXED_PLAN.epoch_length.get();
        world.reach(&validators, target).await;

        // Start a node that has never run. It syncs every block from genesis across both marshals.
        world.launch(OBSERVER, 0).await;
        let target = world.tip(0) + FIXED_PLAN.epoch_length.get();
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

        // Every node stores certificates of both schemes in the right marshal and agrees on the tip.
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
        format!("{}-{}", world.context.auditor().state(), digests[0])
    })
}

/// Runs the network in dynamic random mode across BLS12-381, ML-DSA-65, and FN-DSA-512 and
/// switching back and forth between `marshal::standard` and `marshal::coding`, verifying live
/// transitions, crash recovery, and late observer sync from genesis.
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

        // Advance until all three certificate schemes, all three handshake suites, and both
        // marshal switches (Standard -> Coding and Coding -> Standard) have occurred live.
        let mut epoch = 0u64;
        loop {
            epoch += 1;
            let height = world.last(epoch);
            world.reach(&validators, height).await;
            let (seen_certs, seen_modes) = world.check_finalizations(0, height).await;
            let seen_handshakes = Era::ALL
                .into_iter()
                .all(|era| world.connections.count(era) > 0);
            let schedule = world.expected_schedule(0, Epoch::new(epoch)).await;
            let saw_std_to_coding = schedule
                .windows(2)
                .any(|w| w[0].1 == Dissemination::Standard && w[1].1 == Dissemination::Coding);
            let saw_coding_to_std = schedule
                .windows(2)
                .any(|w| w[0].1 == Dissemination::Coding && w[1].1 == Dissemination::Standard);
            if seen_certs.len() == Era::ALL.len()
                && seen_modes.len() == Dissemination::ALL.len()
                && seen_handshakes
                && saw_std_to_coding
                && saw_coding_to_std
                && epoch >= 5
            {
                break;
            }
            assert!(
                epoch < 24,
                "random mode must exercise all three eras and bidirectional standard <-> coding switches within 24 epochs"
            );
        }

        // Stop one validator, let the others advance two more epochs across random boundaries,
        // then restart it and confirm it catches up across both marshals.
        world.stop(RESTARTED).await;
        let running = [0, 1, 2];
        epoch += 2;
        world.reach(&running, world.last(epoch)).await;
        world.launch(RESTARTED, 1).await;
        epoch += 1;
        world.reach(&validators, world.last(epoch)).await;

        // Start a late observer from genesis and confirm it derives every epoch's era and
        // dissemination mode from finalized boundary blocks and syncs the entire chain.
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

        // Every node stores valid certificates matching each epoch's era and dissemination mode,
        // and all nodes agree on the chain tip.
        let mut digests = Vec::new();
        for &index in &nodes {
            let (seen_eras, seen_modes) = world.check_finalizations(index, target).await;
            assert_eq!(
                seen_eras.len(),
                Era::ALL.len(),
                "node {index} must store certificates from all three eras"
            );
            assert_eq!(
                seen_modes.len(),
                Dissemination::ALL.len(),
                "node {index} must store finalizations from both standard and coding marshals"
            );
            digests.push(world.block_digest(index, target).await);
        }
        assert!(digests.iter().all(|digest| *digest == digests[0]));
        format!("{}-{}", world.context.auditor().state(), digests[0])
    })
}

/// Checks that a network of four validators upgrades its handshake, record protocol, certificate
/// scheme, and marshal dissemination (`standard` -> `coding`) at an epoch boundary without
/// stopping.
#[test]
fn network_upgrades_without_stopping() {
    let state = upgrade(0);
    assert_eq!(state, upgrade(0));
}

/// Checks that a network of four validators dynamically switches across BLS12-381, ML-DSA-65, and
/// FN-DSA-512 and back and forth between `marshal::standard` and `marshal::coding` at epoch
/// boundaries derived from finalized blocks.
#[test]
fn network_switches_randomly_across_three_eras() {
    let state = random_eras(0);
    assert_eq!(state, random_eras(0));
}
