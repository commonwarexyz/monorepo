//! Observe which suite each connection of a node runs under.

use crate::{
    keys::{Handshake, Network, Suite},
    types::{Era, PublicKey},
};
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::Upgrader;
use commonware_utils::sync::Mutex;
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    sync::Arc,
};
use tracing::info;

/// The latest handshake between two nodes: the node that completed it, its peer, and the suite
/// it ran under.
pub type Connection = (PublicKey, PublicKey, Suite);

/// The handshakes nodes complete. Clones share it, so several nodes can write to it.
#[derive(Clone, Default)]
pub struct Connections(Arc<Mutex<Handshakes>>);

/// State shared by the clones of [Connections].
#[derive(Default)]
struct Handshakes {
    /// Suite of the latest handshake of each node with each peer.
    latest: BTreeMap<(PublicKey, PublicKey), Suite>,

    /// Number of handshakes completed under each era's suite.
    counts: HashMap<Era, u64>,
}

impl Connections {
    /// Returns the latest handshake of each node with each peer.
    pub fn latest(&self) -> Vec<Connection> {
        self.0
            .lock()
            .latest
            .iter()
            .map(|((local, peer), suite)| (local.clone(), peer.clone(), suite.clone()))
            .collect()
    }

    /// Returns the number of handshakes completed so far under `era`'s suite.
    pub fn count(&self, era: Era) -> u64 {
        self.0.lock().counts.get(&era).copied().unwrap_or(0)
    }

    /// Returns the number of handshakes completed so far under a classical suite.
    pub fn classical(&self) -> u64 {
        self.count(Era::Classical)
    }

    /// Records a completed handshake.
    fn record(&self, local: PublicKey, peer: PublicKey, suite: Suite, era: Option<Era>) {
        info!(%peer, handshake = ?era, "connected");
        let mut handshakes = self.0.lock();
        if let Some(era) = era {
            *handshakes.counts.entry(era).or_default() += 1;
        }
        handshakes.latest.insert((local, peer), suite);
    }
}

/// Upgrader that runs [Handshake] and records each connection it completes.
///
/// Each side of a connection records it once, with the suite of its peer:
///
/// ```text
///   A dials B     A records (A, B, suite of B)
///                 B records (B, A, suite of A)
/// ```
#[derive(Clone)]
pub struct Observed {
    inner: Handshake,
    suites: Arc<BTreeMap<PublicKey, [(Suite, Era); Era::ALL.len()]>>,
    connections: Connections,
}

impl Observed {
    /// Returns an upgrader that runs `inner` and records its connections in `connections`.
    pub fn new(inner: Handshake, network: &Network, connections: Connections) -> Self {
        let suites = network
            .peers()
            .map(|peer| {
                (
                    peer.identity.name.clone(),
                    Era::ALL.map(|era| (peer.identity.suite(era), era)),
                )
            })
            .collect();
        Self {
            inner,
            suites: Arc::new(suites),
            connections,
        }
    }

    #[cfg(test)]
    pub(crate) fn era(&self, peer: &PublicKey, suite: &Suite) -> Option<Era> {
        Self::lookup_era(&self.suites, peer, suite)
    }

    fn lookup_era(
        suites: &BTreeMap<PublicKey, [(Suite, Era); Era::ALL.len()]>,
        peer: &PublicKey,
        suite: &Suite,
    ) -> Option<Era> {
        suites
            .get(peer)?
            .iter()
            .find_map(|(candidate, era)| (candidate == suite).then_some(*era))
    }
}

impl Upgrader for Observed {
    const MAX_SIZE: u32 = <Handshake as Upgrader>::MAX_SIZE;

    type Name = PublicKey;
    type Suite = Suite;
    type Error = <Handshake as Upgrader>::Error;
    type Sender<I: Stream, O: Sink> = <Handshake as Upgrader>::Sender<I, O>;
    type Receiver<I: Stream, O: Sink> = <Handshake as Upgrader>::Receiver<I, O>;

    fn name(&self) -> PublicKey {
        self.inner.name()
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: PublicKey,
        suite: Suite,
        stream: I,
        sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let Self {
            inner,
            suites,
            connections,
        } = self;
        let local = inner.name();
        let connection = inner
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                stream,
                sink,
            )
            .await?;
        let era = Self::lookup_era(&suites, &peer, &suite);
        connections.record(local, peer, suite, era);
        Ok(connection)
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<(PublicKey, Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(PublicKey) -> F + Send,
        F: Future<Output = Vec<Suite>> + Send,
    {
        let Self {
            inner,
            suites,
            connections,
        } = self;
        let local = inner.name();
        let (peer, suite, sender, receiver) = inner
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await?;
        let era = Self::lookup_era(&suites, &peer, &suite);
        connections.record(local, peer.clone(), suite.clone(), era);
        Ok((peer, suite, sender, receiver))
    }
}
