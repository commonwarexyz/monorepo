//! Observe the suites each node authenticates during a handshake.

use crate::{
    keys::{Entries, Handshake, Network, Suite},
    types::{Era, PublicKey},
};
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::{Admission, Upgrader};
use commonware_utils::sync::Mutex;
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    sync::Arc,
};
use tracing::info;

#[cfg(test)]
mod traffic;

#[cfg(test)]
use traffic::ObservedReceiver;

/// Logs WOTS+C traffic after the stream authenticates each record.
#[cfg(not(test))]
pub struct ObservedReceiver<R> {
    inner: R,
    wots_peer: Option<PublicKey>,
}

#[cfg(not(test))]
impl<R: commonware_stream::Receiver> commonware_stream::Receiver for ObservedReceiver<R> {
    type Error = R::Error;

    async fn recv(&mut self) -> Result<commonware_runtime::IoBufs, Self::Error> {
        let message = self.inner.recv().await?;
        if let Some(peer) = &self.wots_peer {
            tracing::debug!(%peer, bytes = message.len(), "received WOTS+C message");
        }
        Ok(message)
    }
}

/// The latest handshake between two nodes: the node that completed it, its peer, and the suite
/// of the peer it ran under.
pub type Connection = (PublicKey, PublicKey, Suite);

/// Which end of a handshake a node was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The node dialed its peer.
    Dialer,
    /// The node answered a dial of its peer.
    Listener,
}

/// A handshake one node completed.
///
/// ```text
///   local (own key)  <------- handshake ------->  peer (peer key)
///   own:  era of the suite the local node authenticated under
///   peer: era of the suite the peer authenticated under
/// ```
///
/// Both ends run one registry entry, so the two eras differ only between [Era::FnDsa] and
/// [Era::Rekeyed], which share an entry: a listener answers under whichever key it holds that
/// was dialed. An era is `None` when the suite is not one the network gives the node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Completed {
    /// Node that completed the handshake.
    pub local: PublicKey,

    /// Its peer.
    pub peer: PublicKey,

    /// Whether the local node dialed or listened.
    pub role: Role,

    /// Era of the suite the local node authenticated under.
    pub own: Option<Era>,

    /// Era of the suite the peer authenticated under.
    pub era: Option<Era>,
}

/// The handshakes nodes complete. Clones share it, so several nodes can write to it.
#[derive(Clone, Default)]
pub struct Connections(Arc<Mutex<Handshakes>>);

/// State shared by the clones of [Connections].
#[derive(Default)]
struct Handshakes {
    /// Suite of the latest handshake of each node with each peer.
    latest: BTreeMap<(PublicKey, PublicKey), Suite>,

    /// Number of handshakes completed, by what [Completed] tells of each.
    counts: HashMap<Completed, u64>,

    /// Tracks which open receivers have read an authenticated record.
    #[cfg(test)]
    traffic: traffic::Traffic,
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

    /// Returns the number of handshakes completed so far that `matches` selects.
    pub fn count(&self, matches: impl Fn(&Completed) -> bool) -> u64 {
        self.0
            .lock()
            .counts
            .iter()
            .filter(|(completed, _)| matches(completed))
            .map(|(_, count)| count)
            .sum()
    }

    /// Records a completed handshake.
    fn record(&self, completed: Completed, suite: Suite) {
        let Completed {
            peer,
            role,
            own,
            era,
            ..
        } = &completed;
        info!(%peer, ?role, handshake = ?era, own = ?own, "handshake completed");
        let mut handshakes = self.0.lock();
        handshakes
            .latest
            .insert((completed.local.clone(), completed.peer.clone()), suite);
        *handshakes.counts.entry(completed).or_default() += 1;
    }
}

/// Suite of one node in each era.
type Suites = BTreeMap<PublicKey, [(Suite, Era); Era::ALL.len()]>;

/// Records each completed [Handshake] before lookup decides whether to install the link.
///
/// Each side records the suite of its peer.
///
/// ```text
///   A dials B     A records (A, B, Dialer, suite of B)
///                 B records (B, A, Listener, suite of A)
/// ```
#[derive(Clone)]
pub struct Observed {
    inner: Handshake,
    suites: Arc<Suites>,
    connections: Connections,
}

impl Observed {
    /// Records handshakes completed by `inner` in `connections`.
    pub fn new(inner: Handshake, network: &Network, connections: Connections) -> Self {
        let entries = Entries::new(&inner);
        let suites = network
            .peers()
            .map(|peer| {
                (
                    peer.identity.name.clone(),
                    Era::ALL.map(|era| (entries.suite(&peer.identity, era), era)),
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

    /// Returns the era in which the network gives `peer` the suite `suite`.
    fn lookup_era(suites: &Suites, peer: &PublicKey, suite: &Suite) -> Option<Era> {
        suites
            .get(peer)?
            .iter()
            .find_map(|(candidate, era)| (candidate == suite).then_some(*era))
    }

    /// Records a handshake the local node completed with `peer` in `role`, under its `own`
    /// suite and the suite `suite` of the peer.
    fn record<R>(
        &self,
        peer: PublicKey,
        role: Role,
        own: &Suite,
        suite: Suite,
        receiver: R,
    ) -> ObservedReceiver<R> {
        let local = self.inner.name();
        let completed = Completed {
            own: Self::lookup_era(&self.suites, &local, own),
            era: Self::lookup_era(&self.suites, &peer, &suite),
            local,
            peer,
            role,
        };
        #[cfg(test)]
        let receiver = self.connections.observe(receiver, &completed, own, &suite);
        #[cfg(not(test))]
        let receiver = ObservedReceiver {
            inner: receiver,
            wots_peer: matches!(suite, Suite::Signed { .. }).then(|| completed.peer.clone()),
        };
        self.connections.record(completed, suite);
        receiver
    }
}

impl Upgrader for Observed {
    const MAX_SIZE: u32 = <Handshake as Upgrader>::MAX_SIZE;

    type Name = PublicKey;
    type Suite = Suite;
    type Error = <Handshake as Upgrader>::Error;
    type Sender<I: Stream, O: Sink> = <Handshake as Upgrader>::Sender<I, O>;
    type Receiver<I: Stream, O: Sink> = ObservedReceiver<<Handshake as Upgrader>::Receiver<I, O>>;

    fn name(&self) -> PublicKey {
        self.inner.name()
    }

    fn pairs(own: &Suite, peer: &Suite) -> bool {
        <Handshake as Upgrader>::pairs(own, peer)
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: PublicKey,
        suite: Suite,
        own: Option<Suite>,
        stream: I,
        sink: O,
    ) -> Result<(Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let (own, sender, receiver) = self
            .inner
            .clone()
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                own,
                stream,
                sink,
            )
            .await?;
        let receiver = self.record(peer, Role::Dialer, &own, suite, receiver);
        Ok((own, sender, receiver))
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<
        (
            PublicKey,
            Suite,
            Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        Self::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(PublicKey) -> F + Send,
        F: Future<Output = Admission<Suite>> + Send,
    {
        let (peer, suite, own, sender, receiver) = self
            .inner
            .clone()
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await?;
        let receiver = self.record(peer.clone(), Role::Listener, &own, suite.clone(), receiver);
        Ok((peer, suite, own, sender, receiver))
    }
}
