//! End-to-end runs of the upgrade schedule on the deterministic runtime, over real lookup networking.
//!
//! # Timing
//!
//! - Handshake counts show which keys a peer accepted, even if lookup declined the connection.
//!   To check that a link works, wait for both ends to receive traffic under the expected keys.
//! - A node is stopped in an era by its own tip. Blocks are at least 250 ms apart and backfill is
//!   rate limited, so the poll that first sees the tip in the era sees it a few blocks in.
//! - [Reach] controls which end of a pair can open a connection. A dial to a closed port
//!   still starts the cooldown and can delay a connection in the other direction.
//!
//! One bound on time remains. A node that is behind must complete a first handshake before the
//! others evict the peer sets it shares with them. Each plan leaves that window at least five
//! epochs of chain time, 25 seconds or more, and a first handshake takes a few dials about a
//! second apart.

use crate::{
    config::{Dissemination, Era, Plan},
    handshake::{Completed, Connections, Observed, Role},
    keys::{Identity, Keys, Network, Suite},
    orchestrator::next_standard_height,
    types::{Certificate, CodingMarshal, Committee, Digest, Provider, PublicKey, Verifier},
    validator::{self, Started},
};
use commonware_consensus::{
    Epochable as _,
    simplex::{
        marshal::core::Processed, scheme::wots_c::fallback::Certificate as FallbackCertificate,
        types::Finalization,
    },
    types::{Epoch, Epocher as _, Height},
};
use commonware_cryptography::{
    Blake3, Committable as _, Digest as DigestTrait, Digestible as _, Sha3_256,
    certificate::{Provider as _, Roster as _, indexed},
};
use commonware_cryptography_ml_kem::{MlKem768, MlKem1024};
use commonware_p2p::Provider as _;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, Runner as _, Strategizer as _, Supervisor as _, deterministic, mocks,
};
use commonware_stream::{Admission, Receiver as _, Sender as _, Upgrader as _, cups, sake};
use commonware_stream_wots_c::Chains;
use commonware_utils::{NZU64, NZUsize, channel::oneshot, test_rng};
use rstest::rstest;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::pin,
    time::Duration,
};

/// Number of validators. They take positions zero to three.
const VALIDATORS: u64 = 4;

/// Position of the validator that stops, restarts, or falls behind.
const RESTARTED: u64 = 3;

/// Position of the node that does not vote.
const OBSERVER: u64 = 4;

/// Position of every node.
const NODES: [u64; 5] = [0, 1, 2, RESTARTED, OBSERVER];

/// In [upgrade], each epoch spans ten heights and each upgrade is two epochs apart.
///
/// ```text
///   epoch          0 .. 1      2 .. 3    4 .. 5    6 .. 7    8 .. 9      10 ..
///   era            Classical   MlDsa     FnDsa     Rekeyed   MlKem1024   WotsC
///   committee      Classical   MlDsa     FnDsa     Rekeyed   Rekeyed     WotsC
///   dissemination  Standard    Coding
/// ```
const UPGRADE_PLAN: Plan = Plan::new(NZU64!(10), [2, 4, 6, 8, 10]);

/// Plan of [two_eras_behind]: [Era::FnDsa] from epoch 2, and no later era within the run.
const BEHIND_PLAN: Plan = Plan::new(NZU64!(20), [1, 2, 1_000, 2_000, 3_000]);

/// Epoch of [BEHIND_PLAN] the validators reach before a node starts from genesis, two eras behind
/// them. The node shares two suites with them: the classical one of epoch 0 and the ML-DSA one
/// of epochs 0 and 1. The validators track the sets of their last eight epochs, so they track
/// the first through epoch 7 and the second through epoch 8.
const BEHIND_JOIN_EPOCH: u64 = 3;

/// How a node and its peers can reach each other during one run of the node.
///
/// Each run chooses its listening port and peer addresses to control which dials can succeed.
///
/// ```text
///   reach            the node listens on         the peer sets of the node name
///   Both             the port its peers dial     the port every peer listens on
///   Dials            a port no peer set names    the port every peer listens on
///   DialsValidators  a port the observer dials   validators as primary, observers as secondary
///   Listens          the port its peers dial     ports nobody listens on
///   DialsOne(p)      a port no peer set names    the port p listens on now, no other
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// The node dials its peers and they dial it.
    Both,
    /// Only dials from this node can succeed.
    Dials,
    /// The node dials only validators and accepts connections from the observer.
    DialsValidators,
    /// Only dials to this node can succeed.
    Listens,
    /// The node dials one peer. No other connection of the node can form.
    DialsOne(u64),
}

/// Returns the port the peer sets of the validators name for the node at position `index`.
const fn named(index: u64) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9_000 + index as u16)
}

/// Each run gets a fresh port outside the default peer sets.
fn unnamed(index: u64, run: u64) -> SocketAddr {
    let port = 9_100 + 10 * u16::try_from(run).unwrap() + index as u16;
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Returns a port nobody listens on, in place of the address of the node at position `index`.
const fn dead(index: u64) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8_000 + index as u16)
}

impl Identity {
    /// Build the suite specified for this era independently of the registered entries.
    pub(super) fn expected_suite(&self, era: Era) -> Suite {
        match era {
            Era::Classical => Suite::keyed::<PublicKey, _, Blake3>(
                sake::X25519,
                sake::KeyedVersion::V0,
                cups::Version::V0,
            ),
            Era::MlDsa => {
                Suite::named::<_, _, Sha3_256>(self.ml_dsa.clone(), MlKem768, 0, cups::Version::V1)
            }
            Era::FnDsa => {
                Suite::named::<_, _, Sha3_256>(self.fn_dsa.clone(), MlKem768, 1, cups::Version::V1)
            }
            Era::Rekeyed => {
                Suite::named::<_, _, Sha3_256>(self.rekeyed.clone(), MlKem768, 1, cups::Version::V1)
            }
            Era::MlKem1024 => Suite::named::<_, _, Sha3_256>(
                self.rekeyed.clone(),
                MlKem1024,
                2,
                cups::Version::V1,
            ),
            Era::WotsC => Suite::sips::<Chains, Blake3>(self.slh_dsa.clone(), 3),
        }
    }
}

/// The nodes of one test network and what they share.
struct World {
    context: deterministic::Context,
    plan: Plan,
    connections: Connections,
    nodes: Vec<Option<(Handle<()>, Started)>>,

    /// Public keys of each node.
    identities: Vec<Identity>,

    /// Committee of each epoch a check has read a certificate of.
    schedule: indexed::Index<Epoch, Committee>,

    /// Number of times each node was started.
    runs: Vec<u64>,

    /// Address each node listened on in its last run.
    listening: Vec<Option<SocketAddr>>,
}

impl World {
    /// Returns a network of [VALIDATORS] validators and one observer on `plan`, with no node
    /// running.
    fn new(context: deterministic::Context, plan: Plan) -> Self {
        let network = Network::from_seeds(plan, VALIDATORS, 1, named);
        Self {
            context,
            plan,
            connections: Connections::default(),
            nodes: NODES.iter().map(|_| None).collect(),
            identities: network.peers().map(|peer| peer.identity.clone()).collect(),
            schedule: indexed::Index::new(),
            runs: vec![0; NODES.len()],
            listening: vec![None; NODES.len()],
        }
    }

    /// Returns the network whose nodes are reached at `address`.
    fn network(&self, address: impl Fn(u64) -> SocketAddr) -> Network {
        Network::from_seeds(self.plan, VALIDATORS, 1, address)
    }

    /// Returns the first height of `epoch`.
    fn first(&self, epoch: u64) -> u64 {
        self.plan.epocher().first(Epoch::new(epoch)).unwrap().get()
    }

    /// Returns the last height of `epoch`.
    fn last(&self, epoch: u64) -> u64 {
        self.plan.epocher().last(Epoch::new(epoch)).unwrap().get()
    }

    /// Starts the node at position `index` with `reach` and waits until it runs.
    async fn launch(&mut self, index: u64, reach: Reach) {
        self.launch_with_pause(index, reach, None).await;
    }

    async fn launch_with_pause(
        &mut self,
        index: u64,
        reach: Reach,
        pause: Option<(Cut, oneshot::Sender<()>)>,
    ) {
        let run = self.runs[index as usize];
        self.runs[index as usize] += 1;
        let listen = match reach {
            Reach::Both | Reach::Listens => named(index),
            Reach::Dials | Reach::DialsValidators | Reach::DialsOne(_) => unnamed(index, run),
        };
        let network = match reach {
            Reach::Both | Reach::Dials => self.network(named),
            Reach::DialsValidators => {
                let mut network = self.network(named);
                network.secondary_observers = true;
                network
            }
            Reach::Listens => self.network(dead),
            Reach::DialsOne(peer) => {
                let address = self.listening[peer as usize].expect("peer must have run");
                self.network(|index| if index == peer { address } else { dead(index) })
            }
        };
        let context = self
            .context
            .child("node")
            .with_attribute("index", index)
            .with_attribute("run", run);
        let config = validator::Config {
            keys: Keys::from_seed(index),
            network,
            listen,
            connections: self.connections.clone(),
            compute_threads: NZUsize!(1),
            pause,
        };
        let (handle, started) = validator::start(context, config);
        let started = started.await.expect("node must start");
        self.nodes[index as usize] = Some((handle, started));
        self.listening[index as usize] = Some(listen);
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

    /// A subscription starts at the latest set, even if registration has already finished.
    async fn wait_for_peer_sets(&self, index: u64, epoch: Epoch) {
        let last = self.plan.peer_sets(epoch).last().unwrap().0;
        let mut updates = self.node(index).tracker.clone().subscribe().await;
        loop {
            let update = updates.recv().await.expect("peer tracker stopped");
            if update.index >= last {
                return;
            }
        }
    }

    async fn coding(&self, index: u64) -> CodingMarshal {
        self.node(index)
            .coding
            .clone()
            .await
            .expect("coding marshal must start")
    }

    /// Returns the height of the last finalized block the application of `index` processed.
    fn tip(&self, index: u64) -> u64 {
        self.node(index)
            .application
            .tip()
            .map_or(0, |height| height.get())
    }

    /// Waits until the application of each of `nodes` has processed the block at `height`.
    async fn reach(&self, nodes: &[u64], height: u64) {
        while nodes.iter().any(|&index| self.tip(index) < height) {
            self.context.sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits until the application of one of `nodes` has processed the block at `height`.
    /// Blocks are at least 250 ms apart, so no node is more than a block past `height` then.
    async fn reach_any(&self, nodes: &[u64], height: u64) {
        while nodes.iter().all(|&index| self.tip(index) < height) {
            self.context.sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits until each of `nodes` has entered `epoch` and processed a block of it. A node
    /// registers the peer sets of an epoch before it starts the engine that finalizes its
    /// blocks.
    async fn enter(&self, nodes: &[u64], epoch: u64) {
        self.reach(nodes, self.first(epoch) + 1).await;
    }

    /// Stops the node at position `index` once it has entered `era`, and checks that it is
    /// still in the first epoch of it.
    async fn stop_in(&mut self, index: u64, era: Era) {
        let epoch = self.plan.start(era).get();
        self.enter(&[index], epoch).await;
        let tip = self.tip(index);
        assert!(
            tip < self.last(epoch),
            "node {index} must be stopped in the first epoch of {era:?}, not at height {tip}"
        );
        self.stop(index).await;
    }

    /// Waits until each of `nodes` has processed the blocks of one more epoch than the furthest
    /// of `ahead` has now, and returns that height.
    async fn catch_up(&self, nodes: &[u64], ahead: &[u64]) -> u64 {
        let tip = ahead.iter().map(|&index| self.tip(index)).max().unwrap();
        let target = tip + self.plan.epoch_length().get();
        self.reach(nodes, target).await;
        target
    }

    /// Returns the name of the node at position `index`.
    fn name(&self, index: u64) -> PublicKey {
        self.identities[index as usize].name.clone()
    }

    /// Returns the number of handshakes the nodes at `a` and `b` completed with each other.
    fn between(&self, a: u64, b: u64) -> u64 {
        let (a, b) = (self.name(a), self.name(b));
        self.connections.count(|handshake| {
            (handshake.local == a && handshake.peer == b)
                || (handshake.local == b && handshake.peer == a)
        })
    }

    /// Returns the number of handshakes completed so far under a suite of `era`.
    fn count(&self, era: Era) -> u64 {
        self.connections
            .count(|handshake| handshake.era == Some(era) || handshake.own == Some(era))
    }

    /// Waits for both nodes to receive traffic under the keys and entry of `era`.
    async fn wait_for_link(&self, a: u64, b: u64, era: Era) {
        let endpoint = |index: u64| {
            let identity = &self.identities[index as usize];
            (identity.name.clone(), identity.expected_suite(era))
        };
        self.connections
            .wait_for_link(endpoint(a), endpoint(b))
            .await;
    }

    /// Returns the first epoch in which a node that ran from genesis tracks no set of `era`, so
    /// it accepts no handshake under a suite of it.
    fn evicted(&self, era: Era) -> u64 {
        (self.plan.start(era).get()..)
            .find(|&epoch| {
                let tracked = self.plan.tracked(Epoch::new(epoch));
                tracked.iter().all(|(_, named)| *named != era)
            })
            .unwrap()
    }

    /// Rebuild the verifier from the last standard block this node stored.
    async fn provider(&self, index: u64) -> Provider {
        let height = Height::new(self.last(self.plan.start(Era::MlDsa).get() - 1));
        let block = self.node(index).standard.get_block(height).await.unwrap();
        let schemes = self.network(named).schemes(&Keys::from_seed(OBSERVER));
        schemes.wots_c.set_boundary(block.digest());
        schemes.provider(self.schedule.clone())
    }

    /// Checks that `finalization` carries a certificate of the committee of its epoch and
    /// verifies under the keys of that committee, and returns the committee.
    fn check_certificate<D: DigestTrait>(
        &self,
        provider: &Provider,
        index: u64,
        finalization: &Finalization<Verifier, D>,
    ) -> Committee {
        let epoch = finalization.epoch();
        let committee = self.plan.era(epoch).committee();
        let payload = finalization.proposal.payload;
        self.schedule.set(epoch, committee);
        let scheme = provider
            .verifier(epoch)
            .expect("schedule must name the epoch");
        assert!(
            matches!(
                (committee, &finalization.certificate),
                (Committee::Classical, Certificate::Classical(_))
                    | (Committee::MlDsa, Certificate::MlDsa(_))
                    | (Committee::FnDsa, Certificate::FnDsa(_))
                    | (Committee::Rekeyed, Certificate::Rekeyed(_))
                    | (Committee::WotsC, Certificate::WotsC(_))
            ),
            "node {index} must store a certificate of {committee:?} for {payload:?} in {epoch}"
        );
        assert!(
            finalization.verify(&mut test_rng(), scheme.as_ref(), &Sequential),
            "certificate of node {index} for {payload:?} in {epoch} must verify under {committee:?}"
        );
        committee
    }

    /// Checks that every finalization node `index` stores up to `through` lives in the marshal
    /// of its epoch (`standard` or `coding`), carries a certificate of the committee of its
    /// epoch, and verifies under the keys of that committee. Returns the committees and
    /// dissemination modes seen.
    async fn check_finalizations(
        &self,
        index: u64,
        through: u64,
    ) -> (Vec<Committee>, BTreeSet<Dissemination>) {
        let epocher = self.plan.epocher();
        let coding_marshal = self.coding(index).await;
        let provider = self.provider(index).await;
        let mut committees = Vec::new();
        let mut modes = BTreeSet::new();
        for height in (1..=through).map(Height::new) {
            let epoch = epocher.containing(height).unwrap().epoch();
            let mode = self.plan.dissemination(epoch);
            let standard = self.node(index).standard.get_finalization(height).await;
            let coding = coding_marshal.get_finalization(height).await;
            let committee = match mode {
                Dissemination::Standard => {
                    assert!(
                        coding.is_none(),
                        "node {index} must not store a coding finalization for standard height {height}"
                    );
                    let Some(finalization) = standard else {
                        continue;
                    };
                    assert_eq!(finalization.epoch(), epoch);
                    self.check_certificate(&provider, index, &finalization)
                }
                Dissemination::Coding => {
                    assert!(
                        standard.is_none(),
                        "node {index} must not store a standard finalization for coding height {height}"
                    );
                    let Some(finalization) = coding else {
                        continue;
                    };
                    assert_eq!(finalization.epoch(), epoch);
                    self.check_certificate(&provider, index, &finalization)
                }
            };
            if !committees.contains(&committee) {
                committees.push(committee);
            }
            modes.insert(mode);
        }
        (committees, modes)
    }

    /// Returns the finalized block digest at `height` on node `index`, as text: SHA-256 from
    /// the standard marshal and BLAKE3 from the coding marshal.
    async fn block_digest(&self, index: u64, height: u64) -> String {
        let height = Height::new(height);
        let epoch = self.plan.epocher().containing(height).unwrap().epoch();
        match self.plan.dissemination(epoch) {
            Dissemination::Standard => self
                .node(index)
                .standard
                .get_info(height)
                .await
                .expect("node must hold standard block at target height")
                .1
                .to_string(),
            Dissemination::Coding => self
                .coding(index)
                .await
                .get_info(height)
                .await
                .expect("node must hold coding block at target height")
                .1
                .to_string(),
        }
    }

    /// Waits until each of `nodes` has processed the block at `height`, checks that they hold the
    /// same block there, and returns its digest.
    async fn agree(&self, nodes: &[u64], height: u64) -> String {
        self.reach(nodes, height).await;
        let mut digests = Vec::new();
        for &index in nodes {
            digests.push(self.block_digest(index, height).await);
        }
        assert!(digests.iter().all(|digest| *digest == digests[0]));
        digests.swap_remove(0)
    }

    /// Checks that the coding marshal of node `index` holds the blocks around the start of
    /// `epoch` as one chain, so no anchor stands in for the last block of the epoch before.
    async fn coding_chain_continues(&self, index: u64, epoch: u64) {
        let last = self.last(epoch - 1);
        let mut parent = None;
        let coding = self.coding(index).await;
        for height in (last - 1..=last + 1).map(Height::new) {
            let block = coding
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

/// Returns the runner of a run with `seed`.
fn runner(seed: u64) -> deterministic::Runner {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(1_800)));
    deterministic::Runner::new(config)
}

#[test]
fn link_requires_traffic_in_both_directions() {
    runner(0).start(|context| async move {
        // Authenticate the pair without starting lookup or sending any records.
        let world = World::new(context, UPGRADE_PLAN);
        let network = world.network(named);
        let node = |index| {
            Observed::new(
                Keys::from_seed(index).handshake(world.context.strategy(NZUsize!(1))),
                &network,
                world.connections.clone(),
            )
        };
        let era = Era::Rekeyed;
        let a = world.identities[0].expected_suite(era);
        let b = world.identities[1].expected_suite(era);
        let (a_sink, b_stream) = mocks::Channel::init();
        let (b_sink, a_stream) = mocks::Channel::init();
        let dial = node(0).dial(
            world.context.child("dial"),
            b"link",
            64,
            world.name(1),
            b.clone(),
            Some(a.clone()),
            a_stream,
            a_sink,
        );
        let listen = node(1).listen(
            world.context.child("listen"),
            b"link",
            64,
            |_| async move { Admission::new(vec![(a, Some(b))]) },
            b_stream,
            b_sink,
        );
        let (dialed, accepted) = futures::join!(dial, listen);
        let (_, mut a_tx, mut a_rx) = dialed.unwrap();
        let (_, _, _, mut b_tx, mut b_rx) = accepted.unwrap();

        // The handshake and a one-way delivery both leave the waiter pending.
        let mut link = pin!(world.wait_for_link(0, 1, era));
        assert!(futures::poll!(link.as_mut()).is_pending());
        a_tx.send(vec![1]).await.unwrap();
        b_rx.recv().await.unwrap();
        assert!(futures::poll!(link.as_mut()).is_pending());

        // Only received records count, and closing the link retires the evidence.
        b_tx.send(vec![2]).await.unwrap();
        assert!(futures::poll!(link.as_mut()).is_pending());
        a_rx.recv().await.unwrap();
        link.await;
        assert!(futures::poll!(pin!(world.wait_for_link(0, 1, Era::FnDsa))).is_pending());
        drop(a_rx);
        assert!(futures::poll!(pin!(world.wait_for_link(0, 1, era))).is_pending());
    });
}

/// The last upgrade changes both the authenticated links and the signing committee.
#[test]
fn wots_c_stream_and_votes_survive_restart() {
    runner(0).start(|context| async move {
        // Start all five nodes on the classical committee.
        let plan = Plan::new(NZU64!(10), [1, 2, 3, 4, 5]);
        let mut world = World::new(context, plan);
        for i in NODES {
            world.launch(i, Reach::Both).await;
        }
        world.reach(&NODES, world.first(3)).await;
        assert_eq!(world.count(Era::WotsC), 0);

        // Restart a validator partway through the first WOTS+C epoch.
        world.agree(&NODES, world.first(5) + 3).await;
        world.stop_in(RESTARTED, Era::WotsC).await;
        world.launch(RESTARTED, Reach::Both).await;

        // With three validators left, the restarted validator must vote to finish this epoch.
        world.stop_in(2, Era::WotsC).await;
        world
            .agree(&[0, 1, RESTARTED, OBSERVER], world.last(6))
            .await;
        world.wait_for_link(0, RESTARTED, Era::WotsC).await;
        world.wait_for_link(0, OBSERVER, Era::WotsC).await;

        // Compare the restarted node's boundary with a different digest.
        let provider = world.provider(RESTARTED).await;
        let other = world.network(named).schemes(&Keys::from_seed(OBSERVER));
        assert!(other.wots_c.verifier(Epoch::new(5)).is_none());
        other.wots_c.set_boundary(Digest::EMPTY);
        let other = other.provider(world.schedule.clone());

        // Check the last certificate on each side of a signing tree change.
        for epoch in [5, 6] {
            let height = Height::new(world.last(epoch));
            let finalization = world
                .coding(OBSERVER)
                .await
                .get_finalization(height)
                .await
                .unwrap();
            assert_eq!(finalization.epoch(), Epoch::new(epoch));
            assert_eq!(
                world.check_certificate(&provider, OBSERVER, &finalization),
                Committee::WotsC
            );
            let Certificate::WotsC(FallbackCertificate::Wots(wots)) = &finalization.certificate
            else {
                panic!("certificate must be pure WOTS+C");
            };
            let scheme = provider.verifier(finalization.epoch()).unwrap();
            let restarted = scheme
                .participants()
                .position(&world.name(RESTARTED))
                .unwrap();
            assert!(wots.signers().iter().any(|i| usize::from(i) == restarted));

            // The same names and keys with a different boundary must fail.
            let wrong = other.verifier(finalization.epoch()).unwrap();
            assert!(!finalization.verify(&mut test_rng(), wrong.as_ref(), &Sequential));
        }
    });
}

/// Check both SLH-DSA keys against the pair admitted for the Ed25519 name.
#[test]
fn wots_c_requires_the_admitted_identity_pair() {
    runner(0).start(|context| async move {
        let world = World::new(context, UPGRADE_PLAN);
        let network = world.network(named);
        let node = |i| {
            Observed::new(
                Keys::from_seed(i).handshake(world.context.strategy(NZUsize!(1))),
                &network,
                world.connections.clone(),
            )
        };
        let suite = |i: usize| world.identities[i].expected_suite(Era::WotsC);

        // Change the dialed key or one side of the pair admitted by the listener.
        for (target, remote, local) in [
            (suite(2), suite(0), suite(1)),
            (suite(1), suite(2), suite(1)),
            (suite(1), suite(0), suite(2)),
        ] {
            let (a_sink, b_stream) = mocks::Channel::init();
            let (b_sink, a_stream) = mocks::Channel::init();
            let dial = node(0).dial(
                world.context.child("dial"),
                b"link",
                64,
                world.name(1),
                target,
                Some(suite(0)),
                a_stream,
                a_sink,
            );
            let listen = node(1).listen(
                world.context.child("listen"),
                b"link",
                64,
                |name| {
                    assert_eq!(name, world.name(0));
                    async move { Admission::new(vec![(remote, Some(local))]) }
                },
                b_stream,
                b_sink,
            );
            let (dialed, accepted) = futures::join!(dial, listen);
            assert!(dialed.is_err());
            assert!(matches!(
                accepted,
                Err(sake::Error::UnacceptedKey | sake::Error::UnacceptedPair)
            ));
        }
        assert_eq!(world.count(Era::WotsC), 0);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cut {
    BeforeAck,
    BeforeAnchor,
    AfterAnchor,
    AfterName,
}

#[test]
fn stopped_marshal_has_no_restart_height() {
    runner(0).start(|context| async move {
        let mut world = World::new(context, UPGRADE_PLAN);
        world.launch(RESTARTED, Reach::Both).await;
        let marshal = world.node(RESTARTED).standard.clone();
        assert!(next_standard_height(&marshal).await.is_some());

        // A lost reply cannot authorize a new engine at genesis.
        world.stop(RESTARTED).await;
        assert_eq!(next_standard_height(&marshal).await, None);
    });
}

/// Recovery replays the standard boundary only while its acknowledgement is outstanding.
#[rstest]
#[case::before_ack(Cut::BeforeAck)]
#[case::before_anchor(Cut::BeforeAnchor)]
#[case::after_anchor(Cut::AfterAnchor)]
#[case::after_name(Cut::AfterName)]
fn restart_at_coding_handoff(#[case] cut: Cut) {
    let plan = Plan::new(NZU64!(5), [1, 3, 5, 7, 9]);
    let height = plan.epocher().last(Epoch::zero()).unwrap();

    // Stop the validator at the selected handoff step.
    let replay = cut == Cut::BeforeAck;
    let (expected, checkpoint) = runner(0).start_and_recover(|context| async move {
        let mut world = World::new(context, plan);
        let (reached, paused) = oneshot::channel();
        world
            .launch_with_pause(RESTARTED, Reach::Both, Some((cut, reached)))
            .await;
        for index in 0..RESTARTED {
            world.launch(index, Reach::Both).await;
        }
        paused.await.expect("validator must reach the handoff");
        let node = world.node(RESTARTED);
        assert_eq!(node.application.first(), Some(Height::zero()));
        assert_eq!(node.application.tip(), Some(height));
        assert_eq!(
            node.standard.get_processed().await,
            Some(Processed::Block(if replay {
                height.previous().unwrap()
            } else {
                height
            }))
        );
        let block = node.standard.get_block(height).await.unwrap();
        world
            .network(named)
            .coding_anchor(block.digest(), height, block.inner().timestamp)
            .await
            .commitment()
    });

    // Reopen the validator alone so peers cannot supply the anchor or advance its progress.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let mut world = World::new(context, plan);
        world.launch(RESTARTED, Reach::Both).await;
        let coding = world.coding(RESTARTED).await;
        let (processed, anchor) = coding
            .get_anchor()
            .await
            .expect("coding must start anchored");
        assert_eq!(processed, Processed::Block(height));
        assert_eq!(anchor.commitment(), expected);
        assert!(coding.get_finalization(height).await.is_none());
        assert_eq!(
            world.node(RESTARTED).application.first(),
            replay.then_some(height)
        );

        // The first new delivery extends the boundary and agrees with the other validators.
        for index in 0..RESTARTED {
            world.launch(index, Reach::Both).await;
        }
        world
            .agree(&[0, 1, 2, RESTARTED], height.next().get())
            .await;
        assert_eq!(
            world.node(RESTARTED).application.first(),
            Some(if replay { height } else { height.next() })
        );
    });
}

/// Runs the network of [UPGRADE_PLAN] through every upgrade with `seed` and returns a digest of
/// the run.
///
/// ```text
///   epoch          0     2     4     6     8        9      10     13     17     21     25
///   validators     ========================================================================
///   observer             ==================================================================
///   era            Clas. MlDsa FnDsa Rekey MlKem1024       WotsC
///   marshal        std   coding
///   evicted                                         Clas.         MlDsa  FnDsa  Rekey  KEM
/// ```
fn upgrade(seed: u64) -> String {
    runner(seed).start(|context| async move {
        // Start the validators. No node registers a set of an era before it enters the era
        // before, so no handshake runs under a later suite until then.
        let mut world = World::new(context, UPGRADE_PLAN);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &validators {
            world.launch(index, Reach::Both).await;
        }
        world.reach_any(&validators, 2).await;
        for era in [Era::FnDsa, Era::Rekeyed, Era::MlKem1024, Era::WotsC] {
            assert_eq!(world.count(era), 0, "no node registered a set of {era:?}");
        }

        // Once the validators run ML-DSA on the coding marshal, start a node that has never
        // run. It syncs every block from genesis across both marshals.
        world
            .enter(&validators, UPGRADE_PLAN.start(Era::MlDsa).get())
            .await;
        world.launch(OBSERVER, Reach::Both).await;

        // Run through the remaining upgrades. Once every node has evicted the last set of an
        // era, sample the handshakes completed under its suites.
        let mut samples = Vec::new();
        for era in [
            Era::Classical,
            Era::MlDsa,
            Era::FnDsa,
            Era::Rekeyed,
            Era::MlKem1024,
        ] {
            world.enter(&NODES, world.evicted(era)).await;
            let completed = world.count(era);
            assert!(completed > 0, "no handshake completed under {era:?}");
            samples.push((era, completed));
        }
        let target = world.catch_up(&NODES, &validators).await;
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Every pair exchanges traffic under the final suite.
        for (i, &node) in NODES.iter().enumerate() {
            for &peer in &NODES[..i] {
                world.wait_for_link(node, peer, Era::WotsC).await;
            }
        }
        for (era, sample) in samples {
            assert_eq!(
                world.count(era),
                sample,
                "no {era:?} handshake may complete after its sets are evicted"
            );
        }

        // Every node stores certificates of every committee in the right marshal, each valid
        // under the keys of its epoch, holds one coding chain across each upgrade after the
        // first, and agrees on the tip.
        for &index in &NODES {
            let (committees, modes) = world.check_finalizations(index, target).await;
            assert_eq!(
                committees,
                [
                    Committee::Classical,
                    Committee::MlDsa,
                    Committee::FnDsa,
                    Committee::Rekeyed,
                    Committee::WotsC,
                ]
            );
            assert_eq!(modes.len(), 2);
            for era in [Era::FnDsa, Era::Rekeyed, Era::MlKem1024, Era::WotsC] {
                let epoch = UPGRADE_PLAN.start(era).get();
                world.coding_chain_continues(index, epoch).await;
            }
        }
        let digest = world.agree(&NODES, target).await;
        format!("{}-{digest}", world.context.auditor().state())
    })
}

/// Runs four validators of [BEHIND_PLAN] into the FN-DSA era, then starts a node from genesis,
/// two eras behind them, and returns a digest of the run.
fn two_eras_behind(seed: u64) -> String {
    runner(seed).start(|context| async move {
        // Start the validators and let them finalize into the FN-DSA era.
        let mut world = World::new(context, BEHIND_PLAN);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &validators {
            world.launch(index, Reach::Both).await;
        }
        world.enter(&validators, BEHIND_JOIN_EPOCH).await;

        // Start a node from genesis. It tracks a classical and an ML-DSA set, so it connects
        // under one of those suites: its classical dials are answered, and the validators fall
        // back to the ML-DSA suite it registers one era ahead. It syncs every block across
        // both upgrades and both marshals.
        world.launch(OBSERVER, Reach::Both).await;
        let target = world.catch_up(&NODES, &validators).await;
        let observer = world.name(OBSERVER);
        assert!(
            world.connections.count(|link| {
                link.local == observer && matches!(link.era, Some(Era::Classical | Era::MlDsa))
            }) > 0,
            "the observer must complete a handshake under a suite older than FN-DSA"
        );
        assert_eq!(
            world.node(OBSERVER).application.first(),
            Some(Height::zero()),
            "the observer must be delivered every block from genesis"
        );

        // Every link of the node moves to the FN-DSA suite.
        for &index in &validators {
            world.wait_for_link(OBSERVER, index, Era::FnDsa).await;
        }

        // The observer stores certificates of all three committees in the right marshal, and
        // every node agrees on the tip.
        let (committees, modes) = world.check_finalizations(OBSERVER, target).await;
        assert_eq!(
            committees,
            [Committee::Classical, Committee::MlDsa, Committee::FnDsa]
        );
        assert_eq!(modes.len(), 2);
        let digest = world.agree(&NODES, target).await;
        format!("{}-{digest}", world.context.auditor().state())
    })
}

/// A validator that falls behind and returns in a run of [rejoin].
struct Rejoin {
    /// Plan of the network.
    plan: Plan,

    /// Era the validator is stopped in.
    behind: Era,

    /// Era the others have entered when it returns.
    ahead: Era,

    /// Which end can dial once it returns: [Reach::Dials] or [Reach::Listens].
    reach: Reach,

    /// Era of the pair it must connect under.
    shared: Era,

    /// An era whose last set the others must have evicted before it returns. No handshake may
    /// then complete under the pair of that era.
    retired: Option<Era>,
}

/// Runs a validator that falls behind and returns once the others are ahead, with `seed`. Checks
/// that it connects under the pair of the shared era, catches up, and moves its links to the
/// pair of the era the others are in.
///
/// ```text
///   Reach::Dials     the node dials the pair of its own era, and the others answer under it
///   Reach::Listens   the others dial their newest pair, which the node refuses, and then
///                    fall back to an older pair that a set of the node also names
/// ```
///
/// Only one direction can succeed. If an era has retired, its last peer set has been evicted
/// and no handshake may complete under its keys.
fn rejoin(seed: u64, run: Rejoin) {
    let Rejoin {
        plan,
        behind,
        ahead,
        reach,
        shared,
        retired,
    } = run;
    runner(seed).start(|context| async move {
        // Start every validator. The one that falls behind takes the port its peers dial in
        // the run that needs it. The others are listeners when it dials and dialers when it
        // listens.
        let mut world = World::new(context, plan);
        let others = [0, 1, 2];
        for &index in &others {
            world.launch(index, Reach::Both).await;
        }
        let (first, role) = match reach {
            Reach::Dials => (Reach::Both, Role::Listener),
            Reach::Listens => (Reach::Dials, Role::Dialer),
            _ => unreachable!("rejoin isolates one direction"),
        };
        world.launch(RESTARTED, first).await;

        // Stop the validator in its era and let the others enter theirs.
        world.stop_in(RESTARTED, behind).await;
        world.enter(&others, plan.start(ahead).get()).await;
        if let Some(era) = retired {
            world.enter(&others, world.evicted(era)).await;
        }

        // The shared keys may be replaced before catch-up ends, so count handshakes across it.
        let name = world.name(RESTARTED);
        let shared_pair = |h: &Completed| {
            h.peer == name && h.role == role && h.own == Some(shared) && h.era == Some(shared)
        };
        let reverse = |h: &Completed| h.peer == name && h.role != role;
        let retired_pair = |h: &Completed| {
            retired.is_some_and(|era| {
                (h.local == name || h.peer == name) && (h.own == Some(era) || h.era == Some(era))
            })
        };
        let accepted = world.connections.count(shared_pair);
        let reversed = world.connections.count(reverse);
        let refused = world.connections.count(retired_pair);

        // Start it again. It connects under the shared pair and catches up.
        world.launch(RESTARTED, reach).await;
        world.catch_up(&[RESTARTED], &others).await;
        assert!(
            world.connections.count(shared_pair) > accepted,
            "the validator must complete a handshake under the {shared:?} pair"
        );

        // Each of its links moves to the pair of the era the network is in.
        for &index in &others {
            world.wait_for_link(RESTARTED, index, ahead).await;
        }
        assert_eq!(
            world.connections.count(reverse),
            reversed,
            "a reverse dial succeeded"
        );
        assert_eq!(
            world.connections.count(retired_pair),
            refused,
            "a handshake used keys from an evicted peer set"
        );

        // It stores valid certificates of the eras it missed and agrees with the others.
        let target = world.catch_up(&[RESTARTED], &others).await;
        let (committees, _) = world.check_finalizations(RESTARTED, target).await;
        assert!(committees.contains(&ahead.committee()));
        world.agree(&[0, 1, 2, RESTARTED], target).await;
    });
}

/// Runs a validator that restarts in `era` on `plan`, and checks that it registers the sets a
/// node that kept running tracks: a node one era behind, which can dial no other node, dials
/// it under the pair of its own era, is answered, and catches up through it alone.
fn restart(seed: u64, plan: Plan, era: Era, behind: Era) {
    runner(seed).start(|context| async move {
        // Start every node, stop the observer in its era, and let the validators enter theirs.
        let mut world = World::new(context, plan);
        let validators: Vec<u64> = (0..VALIDATORS).collect();
        for &index in &NODES {
            world.launch(index, Reach::Both).await;
        }
        world.stop_in(OBSERVER, behind).await;
        world.enter(&validators, plan.start(era).get()).await;

        // Only the observer may initiate this connection. Even a dial to its old port
        // reserves the observer and can cause lookup to refuse the incoming handshake.
        world.stop(RESTARTED).await;
        world.launch(RESTARTED, Reach::DialsValidators).await;
        world.wait_for_peer_sets(RESTARTED, plan.start(era)).await;

        // The certificates it stored before the restart still decode as the committee of
        // their epoch and verify under the keys of that committee.
        let stored = world.first(plan.start(era).get());
        let (committees, _) = world.check_finalizations(RESTARTED, stored).await;
        assert!(committees.contains(&Committee::FnDsa));
        assert!(committees.contains(&behind.committee()));

        // Start the observer where it can dial only the restarted validator. The validator
        // answers under the pair of the era the observer is in, which only an earlier set
        // names, and serves it every block it missed.
        let others = [0, 1, 2];
        let before = others.map(|index| world.between(OBSERVER, index));
        world.launch(OBSERVER, Reach::DialsOne(RESTARTED)).await;
        world.wait_for_link(OBSERVER, RESTARTED, behind).await;
        let target = world.catch_up(&[OBSERVER, RESTARTED], &validators).await;
        assert_eq!(
            others.map(|index| world.between(OBSERVER, index)),
            before,
            "the observer can reach only the restarted validator"
        );
        let (committees, _) = world.check_finalizations(OBSERVER, target).await;
        assert!(committees.contains(&era.committee()));
        world.agree(&NODES, target).await;
    });
}

/// Plan of the runs across the key change: epochs of twenty heights, [Era::FnDsa] in epochs 2
/// and 3, and [Era::Rekeyed] from epoch 4 to the end of the run.
///
/// The validators enter [Era::Rekeyed] in epoch 4 and track the sets of [Era::FnDsa] through
/// epoch 10.
const KEY_CHANGE_PLAN: Plan = Plan::new(NZU64!(20), [1, 2, 4, 20, 24]);

/// Plan of the runs across the entry change: epochs of twenty heights, [Era::Rekeyed] in epochs
/// 3 and 4, and [Era::MlKem1024] from epoch 5.
///
/// The validators enter [Era::MlKem1024] in epoch 5 and track the sets of [Era::Rekeyed] through
/// epoch 11.
const ENTRY_CHANGE_PLAN: Plan = Plan::new(NZU64!(20), [1, 2, 3, 5, 21]);

/// Four validators and a late observer reach the same tip through all six eras.
/// Each link moves to WOTS+C and retired suites admit no new handshakes.
#[test]
fn network_upgrades_without_stopping() {
    let state = upgrade(0);
    assert_eq!(state, upgrade(0));
}

/// Checks that validators in the FN-DSA era reach a node that starts from genesis, two eras
/// behind them, and that it catches up.
#[test]
fn network_reaches_a_node_two_eras_behind() {
    let state = two_eras_behind(0);
    assert_eq!(state, two_eras_behind(0));
}

/// Checks that a validator one era behind across the key change dials the keys it knows and is
/// answered under them by validators that have moved to new keys under the same scheme byte.
#[test]
fn node_behind_dials_across_the_key_change() {
    let run = Rejoin {
        plan: KEY_CHANGE_PLAN,
        behind: Era::FnDsa,
        ahead: Era::Rekeyed,
        reach: Reach::Dials,
        shared: Era::FnDsa,
        retired: None,
    };
    rejoin(0, run);
}

/// Checks that validators refuse the old keys of a validator once they evicted the last set
/// that names them. The validator is stopped in the FN-DSA era and returns after that eviction.
/// It dials the pair of its own era first, as in [node_behind_dials_across_the_key_change], and
/// no handshake completes under it. It connects under the new keys, which it registered one era
/// ahead, and catches up.
#[test]
fn node_behind_is_refused_under_evicted_keys() {
    let run = Rejoin {
        plan: KEY_CHANGE_PLAN,
        behind: Era::FnDsa,
        ahead: Era::Rekeyed,
        reach: Reach::Dials,
        shared: Era::Rekeyed,
        retired: Some(Era::FnDsa),
    };
    rejoin(0, run);
}

/// Checks that a validator one era behind across the entry change dials the entry it knows and
/// is answered under it by validators that have moved to another entry.
#[test]
fn node_behind_dials_across_the_entry_change() {
    let run = Rejoin {
        plan: ENTRY_CHANGE_PLAN,
        behind: Era::Rekeyed,
        ahead: Era::MlKem1024,
        reach: Reach::Dials,
        shared: Era::Rekeyed,
        retired: None,
    };
    rejoin(0, run);
}

/// Validators fall back to the old keys of the same scheme when the returning validator
/// can only accept incoming connections and has yet to register the new keys.
#[test]
fn nodes_ahead_fall_back_across_the_key_change() {
    let run = Rejoin {
        plan: KEY_CHANGE_PLAN,
        behind: Era::MlDsa,
        ahead: Era::Rekeyed,
        reach: Reach::Listens,
        shared: Era::FnDsa,
        retired: None,
    };
    rejoin(0, run);
}

/// Validators fall back to the previous entry when the returning validator can only
/// accept incoming connections and has yet to register the new entry.
#[test]
fn nodes_ahead_fall_back_across_the_entry_change() {
    let run = Rejoin {
        plan: ENTRY_CHANGE_PLAN,
        behind: Era::FnDsa,
        ahead: Era::MlKem1024,
        reach: Reach::Listens,
        shared: Era::Rekeyed,
        retired: None,
    };
    rejoin(0, run);
}

/// Checks that a validator restarted after the key change registers its tracked window again:
/// its stored FN-DSA certificates verify under the old keys, and a node one era behind reaches
/// it under the old keys.
#[test]
fn restart_after_the_key_change_registers_the_tracked_window() {
    restart(0, KEY_CHANGE_PLAN, Era::Rekeyed, Era::FnDsa);
}

/// Checks that a validator restarted after the entry change registers its tracked window again:
/// its stored FN-DSA certificates verify under the keys of their epoch, and a node one era
/// behind reaches it under the entry before.
#[test]
fn restart_after_the_entry_change_registers_the_tracked_window() {
    restart(0, ENTRY_CHANGE_PLAN, Era::MlKem1024, Era::Rekeyed);
}
