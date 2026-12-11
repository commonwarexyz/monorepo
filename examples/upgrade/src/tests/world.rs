//! The nodes of a test network, and what a scenario reads from them.

use crate::{
    config::{Dissemination, Era, Plan},
    handshake::{Connection, Connections},
    keys::Network,
    types::{Certificate, PublicKey},
    validator::Started,
};
use commonware_consensus::{
    Epochable as _,
    types::{Epoch, Epocher as _, Height},
};
use commonware_cryptography::Digestible as _;
use std::{collections::BTreeSet, future::Future, net::SocketAddr, time::Duration};

/// Number of validators. They take positions zero to three.
pub const VALIDATORS: u64 = 4;

/// Position of the validator that stops before each upgrade and restarts after it, and restarts
/// once more in between.
pub const RESTARTED: u64 = 3;

/// Position of the node that joins late and does not vote.
pub const OBSERVER: u64 = 4;

/// Interval at which a scenario polls the nodes.
const POLL: Duration = Duration::from_millis(10);

/// A question about one running node, answered from its application and marshals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    /// Height of the last finalized block the application processed.
    Tip,

    /// Height of the first finalized block the application processed since the node started.
    First,

    /// Checks every finalization stored up to a height (see [World::check_finalizations]).
    Finalizations(u64),

    /// Digest of the finalized block at a height.
    Digest(u64),

    /// Checks that the coding marshal holds one chain across the start of an epoch.
    Chain(u64),

    /// The handshakes the node completed since it started.
    Handshakes,
}

/// The answer to a [Query].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Answers [Query::Tip] and [Query::First].
    Height(Option<u64>),

    /// Answers [Query::Finalizations] with the observed eras and dissemination modes.
    Finalizations(BTreeSet<u8>, BTreeSet<Dissemination>),

    /// Answers [Query::Digest].
    Digest(String),

    /// Answers [Query::Chain].
    Done,

    /// Answers [Query::Handshakes] with the era of the latest handshake with each peer, as
    /// `(peer, era)`, and the number of handshakes under each era, indexed by [Era::to_u8].
    Handshakes(Vec<(u64, Era)>, [u64; Era::ALL.len()]),
}

/// Starts, stops and reads the nodes of a test network.
pub trait Nodes {
    /// Returns the address peers dial to reach the node at position `index`.
    fn address(&self, index: u64) -> SocketAddr;

    /// Starts the node at position `index` for the `run`-th time and waits until it runs.
    fn launch(&mut self, network: &Network, index: u64, run: u64) -> impl Future<Output = ()>;

    /// Stops the node at position `index`, as a crash would.
    fn stop(&mut self, index: u64) -> impl Future<Output = ()>;

    /// Waits for `duration`.
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()>;

    /// Answers `query` about the running node at position `index`.
    fn query(&self, network: &Network, index: u64, query: Query) -> impl Future<Output = Reply>;

    /// Returns the era of the latest handshake of each running node with each peer, as
    /// `(node, peer, era)`.
    fn handshakes(&self, network: &Network) -> impl Future<Output = Vec<(u64, u64, Era)>>;

    /// Returns the number of handshakes all nodes completed so far under `era`'s suite.
    fn count(&self, network: &Network, era: Era) -> impl Future<Output = u64>;
}

/// The nodes of one test network and the network they share.
pub struct World<N> {
    /// The backend that runs the nodes.
    pub nodes: N,

    /// The plan and the nodes of the network.
    pub network: Network,
}

impl<N: Nodes> World<N> {
    /// Returns a network of [VALIDATORS] validators and one observer on `plan`, with no node
    /// running.
    pub fn new(nodes: N, plan: Plan) -> Self {
        let network = Network::from_seeds(plan, VALIDATORS, 1, |index| nodes.address(index));
        Self { nodes, network }
    }

    /// Returns the number of heights in an epoch.
    pub const fn epoch_length(&self) -> u64 {
        self.network.plan.epoch_length.get()
    }

    /// Returns the first height of `epoch`.
    pub fn first(&self, epoch: u64) -> u64 {
        self.network
            .plan
            .epocher()
            .first(Epoch::new(epoch))
            .unwrap()
            .get()
    }

    /// Returns the last height of `epoch`.
    pub fn last(&self, epoch: u64) -> u64 {
        self.network
            .plan
            .epocher()
            .last(Epoch::new(epoch))
            .unwrap()
            .get()
    }

    /// Starts the node at position `index` for the `run`-th time and waits until it runs.
    pub async fn launch(&mut self, index: u64, run: u64) {
        self.nodes.launch(&self.network, index, run).await;
    }

    /// Stops the node at position `index`, as a crash would.
    pub async fn stop(&mut self, index: u64) {
        self.nodes.stop(index).await;
    }

    /// Waits for one poll interval.
    pub async fn poll(&self) {
        self.nodes.sleep(POLL).await;
    }

    /// Answers `query` about the running node at position `index`.
    async fn query(&self, index: u64, query: Query) -> Reply {
        self.nodes.query(&self.network, index, query).await
    }

    /// Returns the number of handshakes all nodes completed so far under `era`'s suite.
    pub async fn count(&self, era: Era) -> u64 {
        self.nodes.count(&self.network, era).await
    }

    /// Returns the height of the last finalized block the application of `index` processed.
    pub async fn tip(&self, index: u64) -> u64 {
        match self.query(index, Query::Tip).await {
            Reply::Height(height) => height.unwrap_or(0),
            reply => panic!("unexpected reply to a tip query: {reply:?}"),
        }
    }

    /// Returns the height of the first finalized block the application of `index` processed
    /// since the node started.
    pub async fn delivered_from(&self, index: u64) -> Option<u64> {
        match self.query(index, Query::First).await {
            Reply::Height(height) => height,
            reply => panic!("unexpected reply to a first query: {reply:?}"),
        }
    }

    /// Returns whether the application of each of `nodes` has processed no block at or above
    /// `height`.
    pub async fn below(&self, nodes: &[u64], height: u64) -> bool {
        for &index in nodes {
            if self.tip(index).await >= height {
                return false;
            }
        }
        true
    }

    /// Waits until the application of each of `nodes` has processed the block at `height`.
    pub async fn reach(&self, nodes: &[u64], height: u64) {
        for &index in nodes {
            while self.tip(index).await < height {
                self.poll().await;
            }
        }
    }

    /// Returns whether the last handshake each of `nodes` completed with every other was under
    /// `target`.
    pub async fn all_handshakes_in(&self, nodes: &[u64], target: Era) -> bool {
        let handshakes = self.nodes.handshakes(&self.network).await;
        nodes.iter().all(|&local| {
            nodes.iter().filter(|&&peer| peer != local).all(|&peer| {
                handshakes
                    .iter()
                    .any(|&(from, to, era)| from == local && to == peer && era == target)
            })
        })
    }

    /// Checks that every finalization node `index` stores up to `through` lives in the expected
    /// marshal (`standard` or `coding`) and carries a certificate of the expected scheme, and
    /// returns the sets of observed eras and dissemination modes.
    pub async fn check_finalizations(
        &self,
        index: u64,
        through: u64,
    ) -> (BTreeSet<u8>, BTreeSet<Dissemination>) {
        match self.query(index, Query::Finalizations(through)).await {
            Reply::Finalizations(eras, modes) => (eras, modes),
            reply => panic!("unexpected reply to a finalizations query: {reply:?}"),
        }
    }

    /// Returns the finalized block digest at `height` on node `index`.
    pub async fn block_digest(&self, index: u64, height: u64) -> String {
        match self.query(index, Query::Digest(height)).await {
            Reply::Digest(digest) => digest,
            reply => panic!("unexpected reply to a digest query: {reply:?}"),
        }
    }

    /// Checks that the coding marshal of node `index` holds the blocks around the start of
    /// `epoch` as one chain, so no anchor stands in for the last block of the epoch before.
    pub async fn coding_chain_continues(&self, index: u64, epoch: u64) {
        let reply = self.query(index, Query::Chain(epoch)).await;
        assert_eq!(reply, Reply::Done, "unexpected reply to a chain query");
    }
}

/// Returns the positions of the two nodes of `connection` and the era of the suite it ran
/// under.
pub fn handshake(network: &Network, (local, peer, suite): &Connection) -> (u64, u64, Era) {
    let position = |name: &PublicKey| {
        (0..)
            .zip(network.peers())
            .find(|(_, node)| node.identity.name == *name)
            .expect("name must be a node of the network")
    };
    let (local, _) = position(local);
    let (peer, node) = position(peer);
    let era = Era::ALL
        .into_iter()
        .find(|&era| node.identity.suite(era) == *suite)
        .expect("connection must run under a suite of the plan");
    (local, peer, era)
}

/// Answers `query` about the running node at position `index` of `network`, which records its
/// handshakes in `connections`.
pub async fn answer(
    node: &Started,
    connections: &Connections,
    network: &Network,
    index: u64,
    query: Query,
) -> Reply {
    let plan = &network.plan;
    match query {
        Query::Tip => Reply::Height(node.application.tip().map(|(height, _)| height.get())),
        Query::First => Reply::Height(node.application.first().map(|height| height.get())),
        Query::Finalizations(through) => {
            let (eras, modes) = finalizations(node, plan, index, through).await;
            Reply::Finalizations(eras, modes)
        }
        Query::Digest(height) => Reply::Digest(digest(node, plan, height).await),
        Query::Chain(epoch) => {
            chain(node, plan, index, epoch).await;
            Reply::Done
        }
        Query::Handshakes => {
            let latest = connections
                .latest()
                .iter()
                .map(|connection| handshake(network, connection))
                .filter(|&(local, _, _)| local == index)
                .map(|(_, peer, era)| (peer, era))
                .collect();
            Reply::Handshakes(latest, Era::ALL.map(|era| connections.count(era)))
        }
    }
}

/// Implements [Query::Finalizations].
async fn finalizations(
    node: &Started,
    plan: &Plan,
    index: u64,
    through: u64,
) -> (BTreeSet<u8>, BTreeSet<Dissemination>) {
    let epocher = plan.epocher();
    let mut seen_eras = BTreeSet::new();
    let mut seen_modes = BTreeSet::new();
    for height in (1..=through).map(Height::new) {
        let epoch = epocher.containing(height).unwrap().epoch();
        let (expected_era, expected_mode) = (plan.era(epoch), plan.dissemination(epoch));
        let std_fin = node.standard.get_finalization(height).await;
        let coding_fin = node.coding.get_finalization(height).await;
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
            (era, _) => {
                panic!("node {index} must store a certificate of the {era:?} scheme at {height}")
            }
        }
    }
    (seen_eras, seen_modes)
}

/// Implements [Query::Digest].
async fn digest(node: &Started, plan: &Plan, height: u64) -> String {
    let height = Height::new(height);
    let epoch = plan.epocher().containing(height).unwrap().epoch();
    let digest = match plan.dissemination(epoch) {
        Dissemination::Standard => {
            node.standard
                .get_info(height)
                .await
                .expect("node must hold standard block at target height")
                .1
        }
        Dissemination::Coding => {
            node.coding
                .get_info(height)
                .await
                .expect("node must hold coding block at target height")
                .1
        }
    };
    digest.to_string()
}

/// Implements [Query::Chain].
async fn chain(node: &Started, plan: &Plan, index: u64, epoch: u64) {
    let last = plan
        .epocher()
        .last(Epoch::new(epoch - 1))
        .expect("epoch before the boundary must exist")
        .get();
    let mut parent = None;
    for height in (last - 1..=last + 1).map(Height::new) {
        let block = node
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
