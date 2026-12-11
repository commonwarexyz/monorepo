//! Runs the [scenarios] with every node in one deterministic runtime, over real `lookup`
//! networking on its simulated network.

use super::{
    scenarios,
    world::{Nodes, OBSERVER, Query, RESTARTED, Reply, World, answer, handshake},
};
use crate::{
    config::Era,
    handshake::Connections,
    keys::{Keys, Network},
    validator::{self, Started},
};
use commonware_runtime::{Clock as _, Handle, Runner as _, Supervisor as _, deterministic};
use commonware_utils::NZU64;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    time::Duration,
};

/// Number of heights in an epoch of the simulated networks.
const EPOCH_LENGTH: NonZeroU64 = NZU64!(5);

/// Returns the address of the node at position `index` in its `run`.
///
/// The deterministic network never frees a bound port, so a node that restarts needs a new
/// one.
fn address(index: u64, run: u64) -> SocketAddr {
    let port = 9_000 + 100 * u16::try_from(run).unwrap() + u16::try_from(index).unwrap();
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Every node of a test network, in one deterministic runtime.
struct Simulated {
    context: deterministic::Context,
    connections: Connections,
    nodes: Vec<Option<(Handle<()>, Started)>>,
}

impl Simulated {
    /// Returns a network with no node running.
    fn new(context: deterministic::Context) -> Self {
        Self {
            context,
            connections: Connections::default(),
            nodes: (0..=OBSERVER).map(|_| None).collect(),
        }
    }

    /// Returns the handles of the running node at position `index`.
    fn node(&self, index: u64) -> &Started {
        let (_, started) = self.nodes[index as usize]
            .as_ref()
            .expect("node must be running");
        started
    }
}

impl Nodes for Simulated {
    fn address(&self, index: u64) -> SocketAddr {
        address(index, u64::from(index == RESTARTED))
    }

    async fn launch(&mut self, network: &Network, index: u64, run: u64) {
        let context = self
            .context
            .child("node")
            .with_attribute("index", index)
            .with_attribute("run", run);
        let config = validator::Config {
            keys: Keys::from_seed(index),
            network: network.clone(),
            listen: address(index, run),
            connections: self.connections.clone(),
        };
        let (handle, started) = validator::start(context, config);
        let started = started.await.expect("node must start");
        self.nodes[index as usize] = Some((handle, started));
    }

    async fn stop(&mut self, index: u64) {
        let (handle, _) = self.nodes[index as usize]
            .take()
            .expect("node must be running");
        handle.abort();
        let _ = handle.await;
    }

    async fn sleep(&self, duration: Duration) {
        self.context.sleep(duration).await;
    }

    async fn query(&self, network: &Network, index: u64, query: Query) -> Reply {
        answer(self.node(index), &self.connections, network, index, query).await
    }

    async fn handshakes(&self, network: &Network) -> Vec<(u64, u64, Era)> {
        self.connections
            .latest()
            .iter()
            .map(|connection| handshake(network, connection))
            .collect()
    }

    async fn count(&self, _: &Network, era: Era) -> u64 {
        self.connections.count(era)
    }
}

/// Returns the configuration of a simulated run with `seed`.
fn config(seed: u64) -> deterministic::Config {
    deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(600)))
}

/// Runs [scenarios::upgrade] with `seed` and returns a digest of the run.
fn upgrade(seed: u64) -> String {
    deterministic::Runner::new(config(seed)).start(|context| async move {
        let auditor = context.auditor();
        let mut world = World::new(Simulated::new(context), scenarios::plan(EPOCH_LENGTH));
        let tip = scenarios::upgrade(&mut world).await;
        format!("{}-{tip}", auditor.state())
    })
}

/// Runs [scenarios::behind] with `seed` and returns a digest of the run.
fn behind(seed: u64) -> String {
    deterministic::Runner::new(config(seed)).start(|context| async move {
        let auditor = context.auditor();
        let mut world = World::new(
            Simulated::new(context),
            scenarios::behind_plan(EPOCH_LENGTH),
        );
        let tip = scenarios::behind(&mut world).await;
        format!("{}-{tip}", auditor.state())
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
